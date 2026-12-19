//! Encrypted watch-list events inside the compliance control room.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{
    Clock, KeyId, Namespace, OperationId, PersonId, ScopeName, Sha256Digest, SpiffeId, UnixMillis,
};
use tatarus_crypto::{HmacKey, PublicKey, aead::SealingKey, dsse, hmac_sha256_fields, sha256};
use tatarus_inspection::SurveillanceAlert;
use tatarus_net::PeerIdentity;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_postgres::{Client, Row};
use zeroize::Zeroizing;

pub mod retirement;

/// Apply to the dedicated control-room database with its migration owner.
pub const POSTGRES_SCHEMA: &str = include_str!("../sql/watch.sql");
/// Exact type of a control-room subject-search approval.
pub const SEARCH_TYPE: &str = "application/vnd.tatarusgate.watch.search.v1+json";
const MAX_PERIODS: usize = 64;
const MAX_BATCH: usize = 64;
const MAX_RESULTS: usize = 512;
const MAX_GRANT_LIFE: Duration = Duration::from_secs(300);
const DB_DEADLINE: Duration = Duration::from_secs(2);
const GRANT_LIMITS: Limits = Limits::new(8192, 12, 128);
const EVENT_LIMITS: Limits = Limits::new(2048, 8, 64);

/// Refusal reasons carry no event, subject, key or match information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WatchError {
    /// Unapproved or expired request.
    #[error("watch-store authority refused")]
    Denied,
    /// Bounds, retention policy or authenticated data failed validation.
    #[error("watch-store evidence refused")]
    Evidence,
    /// Required storage, audit or key custody could not be established.
    #[error("watch-store unavailable")]
    Unavailable,
}

pub mod intake;

/// One approved, nonoverlapping key period from the control room's retention plan.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Period {
    /// Stable identifier of the policy period.
    pub id: ScopeName,
    /// Independent envelope and subject-index key version.
    pub key: KeyId,
    /// First event time in the period.
    pub starts_at: UnixMillis,
    /// Exclusive end of event assignment.
    pub ends_at: UnixMillis,
    /// Exclusive retention cutoff and KMS key destruction time.
    pub destroy_at: UnixMillis,
}

/// One immutable tenant and jurisdiction policy from compliance.
pub struct Schedule {
    tenant: Namespace,
    jurisdiction: Namespace,
    periods: Vec<Period>,
    review: Option<review::Verified>,
}

impl Schedule {
    /// Validates the explicit key lifetimes supplied by compliance.
    ///
    /// # Errors
    /// Rejects overlapping periods, reused key identifiers or invalid lifetimes.
    pub fn new(
        tenant: Namespace,
        jurisdiction: Namespace,
        mut periods: Vec<Period>,
    ) -> Result<Self, WatchError> {
        if periods.is_empty() || periods.len() > MAX_PERIODS {
            return Err(WatchError::Evidence);
        }
        periods.sort_by_key(|period| period.starts_at);
        let mut ids = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for period in &periods {
            if period.starts_at <= UnixMillis::EPOCH
                || period.ends_at <= period.starts_at
                || period.destroy_at < period.ends_at
                || !ids.insert(&period.id)
                || !keys.insert(&period.key)
            {
                return Err(WatchError::Evidence);
            }
        }
        if periods
            .iter()
            .zip(periods.iter().skip(1))
            .any(|(previous, next)| previous.ends_at > next.starts_at)
        {
            return Err(WatchError::Evidence);
        }
        Ok(Self {
            tenant,
            jurisdiction,
            periods,
            review: None,
        })
    }

    /// Periods eligible for the control room's external KMS destruction workflow.
    pub fn due_for_destruction(&self, now: UnixMillis) -> impl Iterator<Item = &Period> {
        self.periods
            .iter()
            .filter(move |period| period.destroy_at <= now)
    }

    fn period(&self, observed: UnixMillis, now: UnixMillis) -> Result<&Period, WatchError> {
        self.periods
            .iter()
            .find(|period| {
                observed >= period.starts_at
                    && observed < period.ends_at
                    && observed <= now
                    && now < period.destroy_at
            })
            .ok_or(WatchError::Evidence)
    }

    async fn recording_period(
        &self,
        custody: &impl Custody,
        resolved: &mut BTreeMap<KeyId, Arc<PeriodKeys>>,
        observed: UnixMillis,
        now: UnixMillis,
    ) -> Result<(&Period, Arc<PeriodKeys>), WatchError> {
        // Validate each event even if another event already used this key.
        let period = self.period(observed, now)?;
        if let Some(keys) = resolved.get(&period.key) {
            return Ok((period, Arc::clone(keys)));
        }
        let keys = custody
            .period(&self.tenant, &self.jurisdiction, &period.key)
            .await?
            .ok_or(WatchError::Unavailable)?;
        resolved.insert(period.key.clone(), Arc::clone(&keys));
        Ok((period, keys))
    }
}

/// Period key material under control-room custody.
pub struct PeriodKeys {
    /// Authenticated encryption key.
    pub sealing: SealingKey,
    /// Distinct secret for per-period subject indexing.
    pub index: HmacKey,
}

/// Production adapters fetch only currently usable keys from the control-room
/// key manager. Restoring an old database must not resurrect destroyed keys.
pub trait Custody: Send + Sync {
    /// Resolve the exact tenant/jurisdiction period without a stale cache.
    fn period(
        &self,
        tenant: &Namespace,
        jurisdiction: &Namespace,
        key: &KeyId,
    ) -> impl Future<Output = Result<Option<Arc<PeriodKeys>>, WatchError>> + Send;

    /// Separate key for the encrypted append-only access ledger.
    fn audit(&self) -> impl Future<Output = Result<(KeyId, Arc<SealingKey>), WatchError>> + Send;
}

pub mod review;

/// A match with its previously authorized opaque subject association.
/// The control-room intake supplies the subject; copied content is excluded.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexedAlert {
    /// Stable opaque data-subject identifier supplied by trusted intake.
    pub subject: Sha256Digest,
    /// Minimized matcher result.
    pub alert: SurveillanceAlert,
}

/// One enrolled approval key associated with a distinct control-room reviewer.
pub struct Approver {
    /// Signed Directory-approved human identity.
    pub person: PersonId,
    /// Pinned current public key.
    pub key: PublicKey,
}

/// An exact read approved by control-room reviewers.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchGrant {
    /// Unique read authorization consumed by the private ledger.
    pub operation: OperationId,
    /// Authorized caller proved independently over mTLS.
    pub reader: SpiffeId,
    /// Scope of the subject lookup.
    pub tenant: Namespace,
    /// Approved data jurisdiction.
    pub jurisdiction: Namespace,
    /// Exact subject the two approvers reviewed.
    pub subject: Sha256Digest,
    /// Optional one-period limit for a large subject request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<ScopeName>,
    /// Inclusive grant start from the approving control room.
    pub issued_at: UnixMillis,
    /// Exclusive expiry.
    pub expires_at: UnixMillis,
}

fn enrollment(approvers: Vec<Approver>) -> Result<BTreeMap<KeyId, Approver>, WatchError> {
    let mut roster = BTreeMap::new();
    for approver in approvers {
        if roster.insert(approver.key.key_id(), approver).is_some() {
            return Err(WatchError::Evidence);
        }
    }
    if roster.len() < 2 || roster.len() > 64 {
        return Err(WatchError::Evidence);
    }
    Ok(roster)
}

fn approved<T: serde::de::DeserializeOwned>(
    roster: &BTreeMap<KeyId, Approver>,
    signed: &[u8],
    payload_type: &str,
) -> Result<T, WatchError> {
    let envelope: dsse::Envelope =
        parse_as(signed, &GRANT_LIMITS).map_err(|_| WatchError::Denied)?;
    if envelope.payload_type != payload_type {
        return Err(WatchError::Denied);
    }
    let evidence = dsse::verify(
        &envelope,
        &|id| roster.get(id).map(|person| person.key.clone()),
        4096,
    )
    .map_err(|_| WatchError::Denied)?;
    let reviewers: BTreeSet<_> = evidence
        .signers()
        .iter()
        .filter_map(|id| roster.get(id))
        .map(|entry| &entry.person)
        .collect();
    if reviewers.len() < 2 {
        return Err(WatchError::Denied);
    }
    parse_as(evidence.payload(), &GRANT_LIMITS).map_err(|_| WatchError::Denied)
}

fn approved_search(
    roster: &BTreeMap<KeyId, Approver>,
    schedule: &Schedule,
    reader: &SpiffeId,
    signed: &[u8],
    now: UnixMillis,
) -> Result<SearchGrant, WatchError> {
    let grant: SearchGrant = approved(roster, signed, SEARCH_TYPE)?;
    if grant.tenant != schedule.tenant
        || grant.jurisdiction != schedule.jurisdiction
        || &grant.reader != reader
        || now < grant.issued_at
        || now >= grant.expires_at
        || grant.expires_at > grant.issued_at.plus(MAX_GRANT_LIFE)
        || grant
            .period
            .as_ref()
            .is_some_and(|id| !schedule.periods.iter().any(|period| &period.id == id))
    {
        return Err(WatchError::Denied);
    }
    Ok(grant)
}

#[derive(Serialize)]
struct EventAddress<'a> {
    tenant: &'a Namespace,
    jurisdiction: &'a Namespace,
    copy: Sha256Digest,
    watch_entry: Sha256Digest,
}

fn address(schedule: &Schedule, alert: &SurveillanceAlert) -> Result<Sha256Digest, WatchError> {
    let bytes = canonical_bytes_of(&EventAddress {
        tenant: &schedule.tenant,
        jurisdiction: &schedule.jurisdiction,
        copy: alert.copy_id,
        watch_entry: alert.entry_id,
    })
    .map_err(|_| WatchError::Evidence)?;
    Ok(sha256(&bytes))
}

fn index(
    schedule: &Schedule,
    period: &Period,
    key: &PeriodKeys,
    subject: Sha256Digest,
) -> Sha256Digest {
    Sha256Digest::from_bytes(hmac_sha256_fields(
        &key.index,
        &[
            b"tatarus/watch/subject/v1",
            schedule.tenant.as_str().as_bytes(),
            schedule.jurisdiction.as_str().as_bytes(),
            period.id.as_str().as_bytes(),
            subject.as_bytes(),
        ],
    ))
}

fn event_aad(
    schedule: &Schedule,
    period: &Period,
    address: Sha256Digest,
    index: Sha256Digest,
) -> Result<Vec<u8>, WatchError> {
    canonical_bytes_of(&(
        "tatarus/watch/event/v1",
        &schedule.tenant,
        &schedule.jurisdiction,
        period,
        address,
        index,
    ))
    .map_err(|_| WatchError::Evidence)
}

async fn check_connection(
    client: &Client,
    database: &str,
    writing: bool,
) -> Result<(), WatchError> {
    const CHECK: &str = "SELECT current_database() = $1::text
        AND NOT pg_catalog.pg_is_in_recovery()
        AND ssl AND version = 'TLSv1.3' AND client_dn IS NOT NULL
        AND current_setting('synchronous_commit') IN ('on', 'remote_apply')
        AND current_setting('fsync') = 'on'
        AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
        AND NOT has_schema_privilege(current_user, 'tatarus_watch', 'CREATE')
        AND NOT has_table_privilege(current_user, 'tatarus_watch.event', 'DELETE,TRUNCATE,TRIGGER')
        AND NOT has_table_privilege(current_user, 'tatarus_watch.access_ledger', 'DELETE,TRUNCATE,TRIGGER')
        AND NOT has_any_column_privilege(current_user, 'tatarus_watch.event', 'UPDATE')
        AND NOT has_any_column_privilege(current_user, 'tatarus_watch.access_ledger', 'UPDATE,SELECT')
        AND (CASE WHEN $2 THEN
             has_table_privilege(current_user, 'tatarus_watch.event', 'INSERT')
             AND NOT has_any_column_privilege(current_user, 'tatarus_watch.event', 'SELECT')
             AND NOT has_any_column_privilege(current_user, 'tatarus_watch.access_ledger', 'INSERT')
        ELSE has_table_privilege(current_user, 'tatarus_watch.event', 'SELECT')
             AND NOT has_any_column_privilege(current_user, 'tatarus_watch.event', 'INSERT')
             AND has_table_privilege(current_user, 'tatarus_watch.access_ledger', 'INSERT') END)
        FROM pg_catalog.pg_stat_ssl JOIN pg_catalog.pg_roles ON rolname = current_user
        WHERE pid = pg_catalog.pg_backend_pid()";
    let row = timeout(DB_DEADLINE, client.query_one(CHECK, &[&database, &writing]))
        .await
        .map_err(|_| WatchError::Unavailable)?
        .map_err(|_| WatchError::Unavailable)?;
    if !get::<bool>(&row, 0)? {
        return Err(WatchError::Unavailable);
    }
    Ok(())
}

fn get<T: for<'a> tokio_postgres::types::FromSql<'a>>(
    row: &Row,
    column: usize,
) -> Result<T, WatchError> {
    row.try_get(column).map_err(|_| WatchError::Unavailable)
}

/// Append-only connection for the authorized compliance matcher.
pub struct Recorder<K> {
    client: Mutex<Client>,
    schedule: Schedule,
    collector: SpiffeId,
    keys: K,
}

impl<K: Custody> Recorder<K> {
    /// Attaches a dedicated mTLS writer with INSERT-only rights.
    ///
    /// # Errors
    /// Refuses a connection with excess privileges or missing durability.
    pub async fn attach(
        client: Client,
        database: &str,
        schedule: Schedule,
        collector: SpiffeId,
        keys: K,
    ) -> Result<Self, WatchError> {
        check_connection(&client, database, true).await?;
        schedule.check_review(&client, true).await?;
        Ok(Self {
            client: Mutex::new(client),
            schedule,
            collector,
            keys,
        })
    }

    /// Commits an entire minimized match batch atomically. The first committed
    /// association for an opaque copy/entry pair is preserved across retries.
    /// Reviewed deployments accept only [authorized copies](intake::Intake::consume).
    ///
    /// # Errors
    /// Refuses more than 64 events, unauthorized collectors, invalid event
    /// periods, missing keys or database failure.
    pub async fn record(
        &self,
        peer: &PeerIdentity,
        clock: &dyn Clock,
        alerts: &[IndexedAlert],
    ) -> Result<(), WatchError> {
        if self.schedule.review.is_some() {
            return Err(WatchError::Denied);
        }
        if alerts.len() > MAX_BATCH {
            return Err(WatchError::Evidence);
        }
        self.record_before(peer, clock, alerts, clock.now(), peer.not_after())
            .await
    }

    async fn check_before_match(&self) -> Result<(), WatchError> {
        // This implicit transaction releases its shared lock immediately.
        // Bound both queueing for the client and the review check.
        timeout(DB_DEADLINE, async {
            let client = self.client.lock().await;
            self.schedule.check_review(&*client, true).await
        })
        .await
        .map_err(|_| WatchError::Unavailable)?
    }

    async fn record_before(
        &self,
        peer: &PeerIdentity,
        clock: &dyn Clock,
        alerts: &[IndexedAlert],
        started: UnixMillis,
        expires: UnixMillis,
    ) -> Result<(), WatchError> {
        if peer.spiffe_id() != &self.collector
            || started < peer.not_before()
            || peer.is_expired_at(started)
        {
            return Err(WatchError::Denied);
        }
        let work = async {
            let mut client = self.client.lock().await;
            let transaction = client
                .transaction()
                .await
                .map_err(|_| WatchError::Unavailable)?;
            // Revalidate after matching, before any custody call or write.
            // Keep the review row locked through the final check and commit.
            self.schedule.check_review(&transaction, true).await?;
            let mut deadline = peer.not_after().min(expires);
            let now = clock.now();
            if now < started || now >= deadline {
                return Err(WatchError::Denied);
            }
            // Share at most MAX_PERIODS lookups across chunks in this transaction.
            // Every retry must consult current custody again.
            let mut resolved = BTreeMap::new();
            // Bound each SQL write, not the number of matches in an authorized
            // copy. Keep all chunks in this transaction so a failed late write
            // or an expired grant cannot leave a committed prefix.
            for chunk in alerts.chunks(MAX_BATCH) {
                let mut addresses = Vec::with_capacity(chunk.len());
                let mut periods = Vec::with_capacity(chunk.len());
                let mut subjects = Vec::with_capacity(chunk.len());
                let mut ciphertexts = Vec::with_capacity(chunk.len());
                for event in chunk {
                    let (period, keys) = self
                        .schedule
                        .recording_period(&self.keys, &mut resolved, event.alert.observed_at, now)
                        .await?;
                    deadline = deadline.min(period.destroy_at);
                    let identifier = address(&self.schedule, &event.alert)?;
                    let subject = index(&self.schedule, period, &keys, event.subject);
                    let aad = event_aad(&self.schedule, period, identifier, subject)?;
                    let bytes = Zeroizing::new(
                        canonical_bytes_of(event).map_err(|_| WatchError::Evidence)?,
                    );
                    let sealed = keys
                        .sealing
                        .seal(&aad, &bytes)
                        .map_err(|_| WatchError::Unavailable)?;
                    addresses.push(identifier.as_bytes().to_vec());
                    periods.push(period.id.as_str());
                    subjects.push(subject.as_bytes().to_vec());
                    ciphertexts.push(sealed);
                }
                transaction.execute(
                    "INSERT INTO tatarus_watch.event (tenant,jurisdiction,address,period,subject_index,sealed)
                     SELECT $1::text,$2::text,b.address,b.period,b.subject_index,b.sealed
                     FROM ROWS FROM (pg_catalog.unnest($3::bytea[]), pg_catalog.unnest($4::text[]),
                                     pg_catalog.unnest($5::bytea[]), pg_catalog.unnest($6::bytea[]))
                     AS b(address,period,subject_index,sealed) ON CONFLICT DO NOTHING",
                    &[&self.schedule.tenant.as_str(), &self.schedule.jurisdiction.as_str(),
                      &addresses, &periods, &subjects, &ciphertexts],
                ).await.map_err(|_| WatchError::Unavailable)?;
            }
            self.schedule.check_review(&transaction, true).await?;
            let completed = clock.now();
            if completed < now || completed >= deadline {
                return Err(WatchError::Denied);
            }
            transaction
                .commit()
                .await
                .map_err(|_| WatchError::Unavailable)
        };
        timeout(DB_DEADLINE, work)
            .await
            .map_err(|_| WatchError::Unavailable)?
    }
}

/// Subject search with a separate control-room identity and access ledger.
pub struct Reader<K> {
    client: Mutex<Client>,
    schedule: Schedule,
    roster: BTreeMap<KeyId, Approver>,
    keys: K,
}

impl<K: Custody> Reader<K> {
    /// Attaches the search session. Database rights are SELECT on encrypted
    /// events and INSERT on the isolated access ledger.
    ///
    /// # Errors
    /// Refuses invalid roster pins or a session with excess privileges.
    pub async fn attach(
        client: Client,
        database: &str,
        schedule: Schedule,
        approvers: Vec<Approver>,
        keys: K,
    ) -> Result<Self, WatchError> {
        if let Some(approved) = &schedule.review
            && approved.review.search_roster != review::roster_commitment(&approvers)?
        {
            return Err(WatchError::Denied);
        }
        let roster = enrollment(approvers)?;
        check_connection(&client, database, false).await?;
        schedule.check_review(&client, false).await?;
        Ok(Self {
            client: Mutex::new(client),
            schedule,
            roster,
            keys,
        })
    }

    /// Returns only the approved subject's still-retained events. Commits an
    /// encrypted, append-only audit record before exposing any result.
    ///
    /// # Errors
    /// Refuses invalid or replayed grants, mismatched encrypted records,
    /// unavailable custody, expired authority or a failed audit commit.
    pub async fn search(
        &self,
        peer: &PeerIdentity,
        clock: &dyn Clock,
        signed: &[u8],
    ) -> Result<Vec<IndexedAlert>, WatchError> {
        let now = clock.now();
        if peer.is_expired_at(now) {
            return Err(WatchError::Denied);
        }
        let grant = approved_search(&self.roster, &self.schedule, peer.spiffe_id(), signed, now)?;
        let work = async {
            let mut client = self.client.lock().await;
            let transaction = client
                .transaction()
                .await
                .map_err(|_| WatchError::Unavailable)?;
            self.schedule.check_review(&transaction, false).await?;
            let (key_id, audit_key) = self.keys.audit().await?;
            let audit = Zeroizing::new(
                canonical_bytes_of(&(&grant, now)).map_err(|_| WatchError::Evidence)?,
            );
            let aad = canonical_bytes_of(&(
                "tatarus/watch/access/v1",
                &self.schedule.tenant,
                &self.schedule.jurisdiction,
                &grant.operation,
                &key_id,
            ))
            .map_err(|_| WatchError::Evidence)?;
            let sealed = audit_key
                .seal(&aad, &audit)
                .map_err(|_| WatchError::Unavailable)?;
            let claimed = transaction.execute(
                "INSERT INTO tatarus_watch.access_ledger (tenant,jurisdiction,request_id,key_id,sealed)
                 VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
                &[&self.schedule.tenant.as_str(), &self.schedule.jurisdiction.as_str(),
                  &grant.operation.as_str(), &key_id.as_str(), &sealed],
            ).await.map_err(|_| WatchError::Unavailable)?;
            if claimed != 1 {
                return Err(WatchError::Denied);
            }
            let mut events = Vec::new();
            let mut deadline = grant.expires_at;
            for period in self.schedule.periods.iter().filter(|period| {
                period.starts_at <= now
                    && now < period.destroy_at
                    && grant.period.as_ref().is_none_or(|id| id == &period.id)
            }) {
                let keys = self
                    .keys
                    .period(
                        &self.schedule.tenant,
                        &self.schedule.jurisdiction,
                        &period.key,
                    )
                    .await?
                    .ok_or(WatchError::Unavailable)?;
                let subject_index = index(&self.schedule, period, &keys, grant.subject);
                let remaining = MAX_RESULTS.saturating_sub(events.len());
                let limit = i64::try_from(remaining.saturating_add(1))
                    .map_err(|_| WatchError::Unavailable)?;
                let rows = transaction.query(
                    "SELECT address,sealed FROM tatarus_watch.event WHERE tenant=$1 AND jurisdiction=$2
                     AND period=$3 AND subject_index=$4 ORDER BY address LIMIT $5",
                    &[&self.schedule.tenant.as_str(), &self.schedule.jurisdiction.as_str(),
                      &period.id.as_str(), &subject_index.as_bytes().as_slice(), &limit],
                ).await.map_err(|_| WatchError::Unavailable)?;
                if rows.len() > remaining {
                    return Err(WatchError::Evidence);
                }
                for row in rows {
                    let raw_id: Vec<u8> = get(&row, 0)?;
                    let id = Sha256Digest::from_bytes(
                        raw_id.try_into().map_err(|_| WatchError::Evidence)?,
                    );
                    let ciphertext: Vec<u8> = get(&row, 1)?;
                    let aad = event_aad(&self.schedule, period, id, subject_index)?;
                    let clear = keys
                        .sealing
                        .open(&aad, &ciphertext)
                        .map_err(|_| WatchError::Evidence)?;
                    let event: IndexedAlert =
                        parse_as(&clear, &EVENT_LIMITS).map_err(|_| WatchError::Evidence)?;
                    if event.subject != grant.subject
                        || address(&self.schedule, &event.alert)? != id
                        || self.schedule.period(event.alert.observed_at, now)?.id != period.id
                    {
                        return Err(WatchError::Evidence);
                    }
                    events.push(event);
                    deadline = deadline.min(period.destroy_at);
                }
            }
            transaction
                .commit()
                .await
                .map_err(|_| WatchError::Unavailable)?;
            self.schedule.check_review(&*client, false).await?;
            let completed = clock.now();
            if completed < now || completed >= deadline || peer.is_expired_at(completed) {
                return Err(WatchError::Denied);
            }
            Ok(events)
        };
        timeout(DB_DEADLINE, work)
            .await
            .map_err(|_| WatchError::Unavailable)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_crypto::Secret;

    // Each key can be fetched exactly once before custody withdraws it.
    struct OncePerPeriod(std::sync::Mutex<BTreeMap<KeyId, Arc<PeriodKeys>>>);

    impl Custody for OncePerPeriod {
        async fn period(
            &self,
            _: &Namespace,
            _: &Namespace,
            key: &KeyId,
        ) -> Result<Option<Arc<PeriodKeys>>, WatchError> {
            Ok(self.0.lock().unwrap().remove(key))
        }

        async fn audit(&self) -> Result<(KeyId, Arc<SealingKey>), WatchError> {
            Err(WatchError::Unavailable)
        }
    }

    #[tokio::test]
    async fn recording_reuses_only_the_exact_period_and_rechecks_retention() {
        let period = |name, start, end, cutoff| Period {
            id: ScopeName::parse(name).unwrap(),
            key: KeyId::parse(name).unwrap(),
            starts_at: UnixMillis(start),
            ends_at: UnixMillis(end),
            destroy_at: UnixMillis(cutoff),
        };
        let schedule = Schedule::new(
            Namespace::parse("finance").unwrap(),
            Namespace::parse("gb").unwrap(),
            vec![period("one", 10, 20, 30), period("two", 20, 30, 40)],
        )
        .unwrap();
        let material = || {
            Arc::new(PeriodKeys {
                sealing: SealingKey::new(&Secret::random().unwrap()).unwrap(),
                index: HmacKey::from_secret(&Secret::random().unwrap()),
            })
        };
        let first = material();
        let second = material();
        let custody = OncePerPeriod(std::sync::Mutex::new(BTreeMap::from([
            (KeyId::parse("one").unwrap(), first.clone()),
            (KeyId::parse("two").unwrap(), second.clone()),
        ])));
        let mut resolved = BTreeMap::new();
        let now = UnixMillis(25);
        for _ in 0..=MAX_BATCH {
            for (at, expected) in [(UnixMillis(19), &first), (UnixMillis(20), &second)] {
                let (_, actual) = schedule
                    .recording_period(&custody, &mut resolved, at, now)
                    .await
                    .unwrap();
                assert!(Arc::ptr_eq(&actual, expected));
            }
        }
        assert!(matches!(
            schedule
                .recording_period(&custody, &mut resolved, UnixMillis(19), UnixMillis(30))
                .await,
            Err(WatchError::Evidence)
        ));
        assert!(matches!(
            schedule
                .recording_period(&custody, &mut BTreeMap::new(), UnixMillis(19), now)
                .await,
            Err(WatchError::Unavailable)
        ));
    }
}
