//! DAT-065, DAT-067, DAT-068 and DAT-076. The control room publishes a
//! reviewed deployment independently. The collector and reader must verify
//! the same signed plan before accessing the database or key custody.

use serde::{Deserialize, Serialize};
use tatarus_canon::{canonical_bytes_of, parse_as};
use tatarus_core::{Clock, Namespace, PersonId, ScopeName, Sha256Digest, UnixMillis};
use tatarus_crypto::{dsse, sha256};
use tokio::time::timeout;
use tokio_postgres::{Client, GenericClient};

use super::{Approver, DB_DEADLINE, GRANT_LIMITS, Schedule, WatchError};

/// Apply as a private migration owner after the event schema.
pub const MIGRATION: &str = include_str!("../sql/access-review.sql");
/// Dedicated DSSE purpose. A search or retirement grant cannot enable the store.
pub const REVIEW_TYPE: &str = "application/vnd.tatarusgate.watch.access-review.v1+json";

/// Local, administrator-controlled pins. Never taken from the review itself.
pub struct ReviewPins {
    /// This installation.
    pub deployment: ScopeName,
    /// Registered head of the control room.
    pub owner: PersonId,
    /// Lowest generation permitted by the independent deployment record.
    pub minimum_generation: i64,
    /// Current compliance reviewer.
    pub compliance: Approver,
    /// Independent internal audit reviewer.
    pub audit: Approver,
}

/// Exact review signed by both enrolled reviewers. Each document digest
/// refers to a dated artifact in the control room's private evidence store.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessReview {
    /// This installation.
    pub deployment: ScopeName,
    /// Approved tenant.
    pub tenant: Namespace,
    /// Approved legal jurisdiction.
    pub jurisdiction: Namespace,
    /// Monotonic configuration generation, never reused.
    pub generation: i64,
    /// Registered head of the control room.
    pub owner: PersonId,
    /// Exact PostgreSQL collector login.
    pub collector: String,
    /// Independent PostgreSQL search login.
    pub reader: String,
    /// Applicable market-abuse or record-keeping obligation.
    pub obligation: Sha256Digest,
    /// Employee monitoring notice.
    pub notice: Sha256Digest,
    /// Monitoring impact assessment.
    pub assessment: Sha256Digest,
    /// Last registration time of those three documents.
    pub documented_at: UnixMillis,
    /// Exact approved retention schedule.
    pub schedule: Sha256Digest,
    /// Exact authorized publisher, receiver, processing domain and copy signing key.
    pub copy_route: Sha256Digest,
    /// Enrolled approvers who may authorize searches.
    pub search_roster: Sha256Digest,
    /// Date of completed access review.
    pub reviewed_at: UnixMillis,
    /// Exclusive end. The database additionally caps it at the UTC quarter boundary.
    pub expires_at: UnixMillis,
}

pub(super) struct Verified {
    pub(super) review: AccessReview,
    digest: Sha256Digest,
}

impl super::intake::CopyRoute {
    /// Commit to the independently configured intake route and grant authority.
    ///
    /// # Errors
    /// Refuses an unencodable route.
    pub fn commitment(&self) -> Result<Sha256Digest, WatchError> {
        canonical_bytes_of(&(
            "watch-copy-route/v1",
            &self.tenant,
            &self.sender,
            &self.receiver,
            &self.domain,
            self.authority.key_id(),
        ))
        .map(|bytes| sha256(&bytes))
        .map_err(|_| WatchError::Evidence)
    }
}

/// Bind the approved person and key associations independent of order.
///
/// # Errors
/// Refuses an invalid roster size or unencodable entry.
pub fn roster_commitment(approvers: &[Approver]) -> Result<Sha256Digest, WatchError> {
    if !(2..=64).contains(&approvers.len()) {
        return Err(WatchError::Evidence);
    }
    let mut members: Vec<_> = approvers
        .iter()
        .map(|a| (a.key.key_id(), &a.person))
        .collect();
    members.sort();
    canonical_bytes_of(&("watch-search-roster/v1", members))
        .map(|bytes| sha256(&bytes))
        .map_err(|_| WatchError::Evidence)
}

impl Schedule {
    /// Commit to this exact ordered set of periods and key identifiers.
    ///
    /// # Errors
    /// Refuses an unencodable schedule.
    pub fn commitment(&self) -> Result<Sha256Digest, WatchError> {
        canonical_bytes_of(&(
            "watch-schedule/v1",
            &self.tenant,
            &self.jurisdiction,
            &self.periods,
        ))
        .map(|v| sha256(&v))
        .map_err(|_| WatchError::Evidence)
    }

    /// Bind this immutable schedule to the exact deployment and two reviewers.
    ///
    /// # Errors
    /// Denies ambiguous identities, absent documents, outdated grants or drift.
    pub fn with_review(
        mut self,
        pins: &ReviewPins,
        signed: &[u8],
        clock: &dyn Clock,
    ) -> Result<Self, WatchError> {
        let envelope: dsse::Envelope =
            parse_as(signed, &GRANT_LIMITS).map_err(|_| WatchError::Denied)?;
        let a = &pins.compliance;
        let b = &pins.audit;
        if envelope.payload_type != REVIEW_TYPE
            || a.person == b.person
            || a.key.key_id() == b.key.key_id()
        {
            return Err(WatchError::Denied);
        }
        let proof = dsse::verify(
            &envelope,
            &|id| {
                [a, b]
                    .into_iter()
                    .find(|signer| signer.key.key_id() == *id)
                    .map(|signer| signer.key.clone())
            },
            4096,
        )
        .map_err(|_| WatchError::Denied)?;
        let review: AccessReview =
            parse_as(proof.payload(), &GRANT_LIMITS).map_err(|_| WatchError::Denied)?;
        let now = clock.now();
        let docs = [review.obligation, review.notice, review.assessment];
        if ![a, b]
            .iter()
            .all(|p| proof.signers().contains(&p.key.key_id()))
            || review.tenant != self.tenant
            || review.jurisdiction != self.jurisdiction
            || review.deployment != pins.deployment
            || review.owner != pins.owner
            || pins.minimum_generation <= 0
            || review.generation < pins.minimum_generation
            || review.collector == review.reader
            || [review.collector.as_str(), review.reader.as_str()]
                .iter()
                .any(|s| s.is_empty() || s.len() > 63)
            || review.documented_at <= UnixMillis::EPOCH
            || review.documented_at >= review.reviewed_at
            || review.reviewed_at > now
            || now >= review.expires_at
            || docs.contains(&Sha256Digest::from_bytes([0; 32]))
            || docs[0] == docs[1]
            || docs[0] == docs[2]
            || docs[1] == docs[2]
            || review.schedule != self.commitment()?
        {
            return Err(WatchError::Denied);
        }
        self.review = Some(Verified {
            review,
            digest: sha256(signed),
        });
        Ok(self)
    }

    /// Run only on the independent registrar's pinned PostgreSQL session.
    /// Retry with identical signed bytes. A different plan needs a higher generation.
    ///
    /// # Errors
    /// Refuses missing proof, stale generations or ambiguous writes.
    pub async fn publish_review(&self, client: &Client) -> Result<(), WatchError> {
        let verified = self.review.as_ref().ok_or(WatchError::Denied)?;
        let r = &verified.review;
        timeout(
            DB_DEADLINE,
            client.query_one(
                "SELECT tatarus_watch.publish_review($1,$2,$3,$4,$5,$6,$7,$8)
                 FROM pg_catalog.pg_stat_ssl
                 WHERE pid = pg_catalog.pg_backend_pid()
                   AND ssl AND client_dn IS NOT NULL AND version = 'TLSv1.3'
                   AND current_user = session_user",
                &[
                    &self.tenant.as_str(),
                    &self.jurisdiction.as_str(),
                    &r.generation,
                    &verified.digest.as_bytes().as_slice(),
                    &r.collector,
                    &r.reader,
                    &r.reviewed_at.as_millis(),
                    &r.expires_at.as_millis(),
                ],
            ),
        )
        .await
        .map_err(|_| WatchError::Unavailable)?
        .map_err(|_| WatchError::Unavailable)?;
        Ok(())
    }

    pub(super) async fn check_review(
        &self,
        client: &impl GenericClient,
        writing: bool,
    ) -> Result<(), WatchError> {
        let check = async {
            let Some(signed) = &self.review else {
                let installed: bool = client
                    .query_one(
                        "SELECT pg_catalog.to_regclass('tatarus_watch.current_review') IS NOT NULL",
                        &[],
                    )
                    .await
                    .and_then(|row| row.try_get(0))
                    .map_err(|_| WatchError::Unavailable)?;
                return if installed {
                    Err(WatchError::Denied)
                } else {
                    Ok(())
                };
            };
            let role = if writing {
                &signed.review.collector
            } else {
                &signed.review.reader
            };
            // Only a transaction running the current approved plan presents
            // the matching commitment to RLS. This automatically clears on
            // commit, rollback or connection loss, including implicit commits.
            let ok: bool = client
                .query_one(
                    "SELECT CASE WHEN current_user = session_user AND session_user::text = $5::text
                        AND tatarus_watch.review_allows($1,$2,$3,$4)
                     THEN pg_catalog.set_config('tatarus.watch_review',
                         pg_catalog.encode($4,'hex'),true) IS NOT NULL ELSE false END",
                    &[
                        &self.tenant.as_str(),
                        &self.jurisdiction.as_str(),
                        &writing,
                        &signed.digest.as_bytes().as_slice(),
                        role,
                    ],
                )
                .await
                .and_then(|row| row.try_get(0))
                .map_err(|_| WatchError::Unavailable)?;
            if ok { Ok(()) } else { Err(WatchError::Denied) }
        };
        timeout(DB_DEADLINE, check)
            .await
            .map_err(|_| WatchError::Unavailable)?
    }
}
