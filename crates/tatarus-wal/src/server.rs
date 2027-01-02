//! The replica server: the three endpoints a Receipt WAL replica offers on
//! the internal network.
//!
//! - `POST /v1/wal/records` stores one signed statement.
//! - `GET /v1/wal/records?after=<position>&limit=<n>` reads records back.
//! - `GET /v1/wal/health` reports the replica's state.
//!
//! # Who the caller is
//!
//! The caller is the SPIFFE ID, and pod instance, of the certificate it
//! proved on the mutual TLS connection (Architecture specification,
//! "Identity and trust"). No header and no member of a body names a caller:
//! headers that claim an identity are removed before the request is read,
//! and the message types have no member for one.
//!
//! # What a replica stores
//!
//! "A replica never stores a statement it cannot attribute." A record is
//! stored only if all of these hold, checked in this order, cheapest first:
//!
//! 1. the envelope has exactly one signature, a payload type that names a
//!    kind of statement, and a payload of a size a statement can have;
//! 2. the caller is an authorised writer, and may write some statement of
//!    this kind, judged from the payload type before any payload is read;
//! 3. the node certificate chain verifies against the pinned trust roots at
//!    the replica's own clock, and certifies a node audit key for the
//!    caller's own SPIFFE ID (and pod instance, if the certificate names
//!    one);
//! 4. the signature verifies under that key, the payload is a canonical
//!    statement of the kind the payload type names, the statement names the
//!    caller as its writer where it names one, and high-impact statements
//!    satisfy the local custody profile (strict production by default);
//! 5. the caller may write this statement: a person's decision on an
//!    unknown outcome is an outcome that only a resolver may write, and a
//!    resolver writes nothing else ([`crate::access`]);
//! 6. the statement's time is within [`MAX_STATEMENT_SKEW`] of the replica's
//!    clock, except an unresolved outcome (`resolved_by` is absent), which
//!    may be up to [`OUTCOME_RECOVERY_HORIZON`] behind that clock. A future
//!    time is never given the longer window. A digest the replica already
//!    holds is acknowledged without a second write; a different statement
//!    for the same operation is a conflict (ADR 0032);
//! 7. the replica holds no contradicting statement (record 0010), and where
//!    the statement is an intent or an outcome other than a person's
//!    decision, the replica holds no intent and no such outcome of the
//!    operation from another instance of the workload.
//!
//! The answer is sent after the record is on disk.
//!
//! # What a reader can hold
//!
//! A replica keeps a page in memory until the reader has taken it, and no timeout covers an
//! answer under way. Each reader may leave [`MAX_UNREAD_PAGES`] pages untaken. A further read
//! is refused as overloaded, so a reader that takes none of its pages cannot fill the memory
//! that writes and the other readers need. A request that the reader gives up counts until the
//! log read it started has ended, because nothing can stop that read.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_canon::{canonical_bytes_of, parse_as};
use tatarus_core::limits::audit::OUTCOME_RECOVERY_HORIZON;
use tatarus_core::{Clock, Reason, Refusal, Sha256Digest, SpiffeId, Stage, UnixMillis};
use tatarus_net::{
    BodyError, PeerIdentity, ServerLimits, ServerTls, ShutdownReport, json_response,
    read_limited_within, strip_untrusted_headers,
};
use tatarus_trust::{TrustRoots, verify_node_chain};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

pub use crate::access::WalAccess;
use crate::record::{RecordError, WalRecord};
use crate::statement::Statement;
use crate::store::{MAX_PAGE_RECORDS, StoreError, StoreOpenReport, WalStore};
use crate::wire::{
    AppendAck, AppendRequest, HEALTH_PATH, HealthReport, MAX_REQUEST_BYTES, RECORDS_PATH,
    REQUEST_LIMITS, ReadResponse, WireRecord, ok_response, refusal_response,
};

/// How far a statement's own time may be from the replica's clock. A writer
/// stamps a statement when it writes it, and it is sent at once, so a
/// statement far from now is a clock that is wrong or a statement that is
/// being replayed under a key that has since been replaced.
pub const MAX_STATEMENT_SKEW: Duration = Duration::from_secs(60);

/// How many records a read returns when it does not say.
const DEFAULT_READ_LIMIT: usize = 100;

/// How many pages one reader may have asked for and not taken yet, over all its connections.
/// The readers of this workspace ask for one page at a time. The rest is room for a second
/// instance under the same identity.
pub const MAX_UNREAD_PAGES: usize = 4;

/// Everything a replica needs besides its store and its TLS configuration.
#[derive(Debug, Clone)]
pub struct ReplicaConfig {
    /// This replica's own SPIFFE ID, named in every acknowledgement.
    pub identity: SpiffeId,
    /// Who may write and read.
    pub access: WalAccess,
    /// The pinned trust roots node certificate chains are verified against.
    pub roots: Arc<TrustRoots>,
    /// The clock the replica judges certificates and statement times by.
    pub clock: Arc<dyn Clock>,
    /// The limits on connections and requests.
    pub limits: ServerLimits,
    /// Version of the access document these grants came from.
    pub access_version: u64,
    /// Digest of that access document.
    pub access_digest: Sha256Digest,
    /// First instant the document may be applied. `None` means no start bound.
    pub access_not_before: Option<UnixMillis>,
    /// First instant the document must stop being applied. `None` means no expiry.
    pub access_not_after: Option<UnixMillis>,
    /// Live copy of the grants. A reload replaces this value; the replica
    /// reads it on every request. `None` uses the fields above for the life
    /// of the process.
    pub publication: Option<Arc<RwLock<PublishedAccess>>>,
}

/// The grants and document stamp a running replica applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedAccess {
    /// Who may write and read.
    pub grants: WalAccess,
    /// Document version.
    pub version: u64,
    /// Document digest.
    pub digest: Sha256Digest,
    /// Optional start of validity.
    pub not_before: Option<UnixMillis>,
    /// Optional end of validity.
    pub not_after: Option<UnixMillis>,
}

impl PublishedAccess {
    /// The stamp carried by `config` at the moment it is built.
    #[must_use]
    pub fn from_config(config: &ReplicaConfig) -> Self {
        Self {
            grants: config.access.clone(),
            version: config.access_version,
            digest: config.access_digest,
            not_before: config.access_not_before,
            not_after: config.access_not_after,
        }
    }

    fn current(&self, now: UnixMillis) -> bool {
        if self.not_before.is_some_and(|start| now.0 < start.0) {
            return false;
        }
        if self.not_after.is_some_and(|end| now.0 >= end.0) {
            return false;
        }
        true
    }
}

impl ReplicaConfig {
    /// Limits for a replica: the defaults of the server, with a request
    /// timeout of five seconds. A write that has not finished then is a
    /// disk that is failing, and the writer's quorum has long moved on.
    #[must_use]
    pub fn default_limits() -> ServerLimits {
        ServerLimits {
            request_timeout: Duration::from_secs(5),
            ..ServerLimits::default()
        }
    }
}

struct State {
    store: WalStore,
    config: ReplicaConfig,
    publication: Arc<RwLock<PublishedAccess>>,
    dropped_bytes_at_open: u64,
    /// The pages each reader may still ask for. Only an enrolled reader gets an entry.
    unread: Mutex<ReaderPages>,
}

#[derive(Default)]
struct ReaderPages(BTreeMap<SpiffeId, Arc<Semaphore>>);

impl ReaderPages {
    /// One of the reader's unread pages, or `None` when it holds them all.
    fn take(&mut self, reader: &SpiffeId) -> Option<OwnedSemaphorePermit> {
        // Access reloads can rotate the entire membership. Only readers still
        // holding pages need a slot, even if their grant has since been removed.
        self.0
            .retain(|_, pages| pages.available_permits() < MAX_UNREAD_PAGES);
        self.0
            .entry(reader.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(MAX_UNREAD_PAGES)))
            .clone()
            .try_acquire_owned()
            .ok()
    }
}

/// The body of a page. It counts as unread until the transport drops its last byte.
struct UnreadPage {
    body: Vec<u8>,
    _unread: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for UnreadPage {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

/// Serves the replica on `listener` until `shutdown` resolves.
///
/// `opened` is the report of the store's opening; the replica repeats its
/// dropped byte count in its health report. Connections are authenticated
/// and limited by [`tatarus_net::serve`]. When it cannot decide, an endpoint
/// answers with a refusal and stores nothing.
pub async fn serve<S>(
    listener: TcpListener,
    tls: ServerTls,
    store: WalStore,
    opened: StoreOpenReport,
    config: ReplicaConfig,
    shutdown: S,
) -> ShutdownReport
where
    S: Future<Output = ()>,
{
    let limits = config.limits;
    let publication = config
        .publication
        .clone()
        .unwrap_or_else(|| Arc::new(RwLock::new(PublishedAccess::from_config(&config))));
    let state = Arc::new(State {
        store,
        config,
        publication,
        dropped_bytes_at_open: opened.log.dropped_bytes,
        unread: Mutex::default(),
    });
    let handler = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
        let state = state.clone();
        async move { handle(&state, request, &peer).await }
    };
    tatarus_net::serve(listener, tls, limits, handler, shutdown).await
}

fn refuse(reason: Reason, stage: Stage) -> Response<Full<Bytes>> {
    refusal_response(&Refusal::new(reason, stage))
}

async fn handle(
    state: &State,
    mut request: Request<Incoming>,
    peer: &PeerIdentity,
) -> Response<Full<Bytes>> {
    // Nothing in a header names a caller; a header that claims to is dropped
    // before anything can read it.
    strip_untrusted_headers(request.headers_mut(), &[]);
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let Ok(published) = published(state) else {
        return refuse(Reason::RecordUnavailable, Stage::Dispatch);
    };
    if !published.current(state.config.clock.now()) {
        return refuse(Reason::RecordUnavailable, Stage::Dispatch);
    }
    let access = &published.grants;
    let caller = peer.spiffe_id();
    match (&method, path.as_str()) {
        (&Method::POST, RECORDS_PATH) => {
            // The caller must be a writer of something before its body is
            // read. Which kinds is judged once the payload type is known.
            if !access.is_writer(caller) {
                tracing::debug!("refused a write from a workload that is not a writer");
                return refuse(Reason::RouteForbidden, Stage::Admit);
            }
            append(state, request, peer).await
        }
        (&Method::GET, RECORDS_PATH) => {
            if !access.may_read(caller) {
                tracing::debug!("refused a read from a workload that is not a reader");
                return refuse(Reason::RouteForbidden, Stage::Admit);
            }
            read(state, &request, caller, &published).await
        }
        (&Method::GET, HEALTH_PATH) => {
            if !access.may_see_health(caller) {
                return refuse(Reason::RouteForbidden, Stage::Admit);
            }
            health(state, &published)
        }
        _ => refuse(Reason::UnsupportedOperation, Stage::Validate),
    }
}

fn health(state: &State, published: &PublishedAccess) -> Response<Full<Bytes>> {
    if state.store.is_poisoned() {
        // A replica that cannot write is down: a load balancer and a
        // monitor must see that, and the quorum client counts it as such.
        return refuse(Reason::RecordUnavailable, Stage::Dispatch);
    }
    ok_response(&HealthReport {
        replica: state.config.identity.clone(),
        last_position: state.store.last_position(),
        dropped_bytes_at_open: state.dropped_bytes_at_open,
        conflicts_refused: state.store.conflicts_refused(),
        access_version: published.version,
        access_digest: published.digest,
    })
}

fn published(state: &State) -> Result<PublishedAccess, ()> {
    state
        .publication
        .read()
        .map(|guard| guard.clone())
        .map_err(|_| ())
}

/// Reads the body and the one statement it holds, and attributes it.
async fn append(
    state: &State,
    request: Request<Incoming>,
    peer: &PeerIdentity,
) -> Response<Full<Bytes>> {
    let deadline = Instant::now()
        .checked_add(state.config.limits.request_timeout)
        .unwrap_or_else(Instant::now);
    let body = match read_limited_within(request.into_body(), MAX_REQUEST_BYTES, deadline).await {
        Ok(body) => body,
        Err(BodyError::TooLarge { .. }) => return refuse(Reason::TooLarge, Stage::Validate),
        Err(BodyError::Read(_) | BodyError::DeadlineExceeded) => {
            return refuse(Reason::MalformedRequest, Stage::Validate);
        }
    };
    let parsed: AppendRequest = match parse_as(&body, &REQUEST_LIMITS) {
        Ok(parsed) => parsed,
        Err(_) => return refuse(Reason::MalformedRequest, Stage::Validate),
    };

    // The payload type is judged before the payload is read, and before any
    // signature is checked: a writer is refused for a kind it has no grant
    // for without costing the replica a verification.
    let record = match WalRecord::from_envelope(parsed.envelope) {
        Ok(record) => record,
        Err(error) => return refuse(error.reason(), Stage::Validate),
    };
    let caller = peer.spiffe_id();
    let Ok(published) = published(state) else {
        return refuse(Reason::RecordUnavailable, Stage::Dispatch);
    };
    if !published.grants.may_write_kind(caller, record.kind()) {
        tracing::debug!(kind = %record.kind(), "refused a statement of a kind the caller may not write");
        return refuse(Reason::RouteForbidden, Stage::Admit);
    }

    let now = state.config.clock.now();
    let key = match verify_node_chain(&parsed.node_chain, &state.config.roots, now) {
        Ok(key) => key,
        Err(_) => return refuse(Reason::Unauthenticated, Stage::Authenticate),
    };
    // The key must be the caller's: its certificate names the SPIFFE ID of
    // the connection, and the pod instance too where the certificate names
    // one. A key certified for another workload proves nothing about this
    // one, however valid it is.
    if key.subject() != caller {
        tracing::debug!("refused a statement signed by a key certified for another workload");
        return refuse(Reason::Unauthenticated, Stage::Authenticate);
    }
    if let Some(pod) = key.pod_uid()
        && peer.pod_uid() != Some(pod)
    {
        tracing::debug!("refused a statement signed by a key certified for another pod");
        return refuse(Reason::Unauthenticated, Stage::Authenticate);
    }

    let verified = match record
        .with_chain(Arc::new(parsed.node_chain))
        .verify_for(&key, state.store.profile)
    {
        Ok(verified) => verified,
        Err(error) => {
            tracing::debug!(%error, "refused a statement that did not verify");
            let stage = match error {
                RecordError::EvaluationCustody => Stage::Dispatch,
                RecordError::Statement(_) | RecordError::Malformed => Stage::Validate,
                RecordError::UnknownPayloadType
                | RecordError::PayloadTooLarge
                | RecordError::SignatureCount
                | RecordError::Encode
                | RecordError::Chain(_)
                | RecordError::WrongKeyClass
                | RecordError::WrongAlgorithm
                | RecordError::UnknownKey
                | RecordError::BadSignature
                | RecordError::NodeMismatch
                | RecordError::OutsideKeyWindow => Stage::Authenticate,
                RecordError::WriterNotGranted => Stage::Admit,
            };
            return refuse(error.reason(), stage);
        }
    };

    // The kind was judged before the payload was read. What the statement
    // says is judged now that it has been: a person's decision is an outcome
    // that only a resolver may write, and a resolver writes nothing else.
    if !published.current(now) {
        tracing::warn!("refused a write outside the access document's validity");
        return refuse(Reason::RecordUnavailable, Stage::Dispatch);
    }
    if !published.grants.may_write(caller, verified.statement()) {
        tracing::debug!(kind = %verified.statement().kind(), "refused a statement the caller may not write");
        return refuse(Reason::RouteForbidden, Stage::Admit);
    }

    if skewed(verified.statement(), now) {
        tracing::debug!("refused a statement whose time is far from the replica's clock");
        return refuse(Reason::MalformedRequest, Stage::Validate);
    }

    match state.store.append(&verified).await {
        Ok(appended) => ok_response(&AppendAck {
            digest: verified.digest(),
            replica: state.config.identity.clone(),
            position: appended.position,
            access_version: published.version,
            access_digest: published.digest,
        }),
        Err(error) => {
            match &error {
                StoreError::Conflict { kind } => {
                    // The digest is a hash and safe to log; it lets an
                    // operator find both statements.
                    tracing::warn!(%kind, digest = %verified.digest().to_hex(), "refused a statement that contradicts one already stored");
                }
                StoreError::OtherWriter { kind } => {
                    tracing::warn!(%kind, digest = %verified.digest().to_hex(), "refused a statement for an operation that another instance dispatched");
                }
                StoreError::ProfileMismatch
                | StoreError::Log(_)
                | StoreError::NoChain
                | StoreError::ChainOfAnotherWriter
                | StoreError::TooLarge
                | StoreError::Encode
                | StoreError::Damaged { .. } => {
                    tracing::error!(%error, "could not store a verified statement");
                }
            }
            refuse(error.reason(), Stage::Dispatch)
        }
    }
}

/// Whether a statement's time is too far from the replica's clock to store.
///
/// A statement dated ahead of the clock is never given more than
/// [`MAX_STATEMENT_SKEW`]. Neither is one dated behind it, with one
/// exception: an outcome that the enforcement point which dispatched the
/// call signed itself. That statement is retried from the node's outcome
/// journal after a quorum was missed, so its lateness measures an outage and
/// not a clock. Refusing it would leave the intent open for good and the
/// journal slot taken for good. The exception widens no authority: the
/// caller is still authenticated now, its key certificate must be in force
/// now and at the statement's time, and the store still refuses an outcome
/// that contradicts one it holds or that another instance dispatched.
fn skewed(statement: &Statement, now: UnixMillis) -> bool {
    outside_window(statement.time(), now, oldest_accepted(statement))
}

fn outside_window(time: UnixMillis, now: UnixMillis, oldest: Duration) -> bool {
    if time > now {
        return time.since(now) > MAX_STATEMENT_SKEW;
    }
    now.since(time) > oldest
}

fn oldest_accepted(statement: &Statement) -> Duration {
    match statement {
        Statement::Outcome(outcome) if outcome.resolved_by.is_none() => OUTCOME_RECOVERY_HORIZON,
        Statement::TaskGrant(_)
        | Statement::Intent(_)
        | Statement::Outcome(_)
        | Statement::Mint(_)
        | Statement::ApprovalUse(_)
        | Statement::RevocationAccepted(_) => MAX_STATEMENT_SKEW,
    }
}

async fn read(
    state: &State,
    request: &Request<Incoming>,
    reader: &SpiffeId,
    admitted: &PublishedAccess,
) -> Response<Full<Bytes>> {
    let Some((after, limit)) = parse_read_query(request.uri().query()) else {
        return refuse(Reason::MalformedRequest, Stage::Validate);
    };
    let Some(unread) = state
        .unread
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take(reader)
    else {
        tracing::debug!("refused a read from a reader that holds its share of unread pages");
        return refuse(Reason::Overloaded, Stage::Admit);
    };
    // The log read goes on when the caller gives up and this handler is dropped. The task
    // holds the place until the read has ended. Otherwise a reader that resets each of its
    // requests could start any number of reads.
    let store = state.store.clone();
    let reading = tokio::spawn(async move { (store.read_after(after, limit).await, unread) });
    let Ok((page, unread)) = reading.await else {
        return refuse(Reason::RecordUnavailable, Stage::Dispatch);
    };
    let page = match page {
        Ok(page) => page,
        Err(error) => {
            tracing::error!(%error, "could not read the log");
            return refuse(error.reason(), Stage::Dispatch);
        }
    };
    let mut records = Vec::with_capacity(page.records.len());
    for stored in &page.records {
        // Every stored record carries its chain; one that does not is not
        // something this replica wrote.
        match WireRecord::of(stored) {
            Some(wire) => records.push(wire),
            None => return refuse(Reason::RecordUnavailable, Stage::Dispatch),
        }
    }
    let answer = ReadResponse {
        records,
        next_after: page.next_after,
        last_position: page.last_position,
    };
    let Ok(body) = canonical_bytes_of(&answer) else {
        return refuse(Reason::RecordUnavailable, Stage::Dispatch);
    };
    // Loading and encoding a page can outlive a grant or cross a reload.
    // Never send a page under a different policy than the one admitting it.
    if !published(state)
        .is_ok_and(|current| &current == admitted && current.current(state.config.clock.now()))
    {
        return refuse(Reason::RecordUnavailable, Stage::Dispatch);
    }
    let page = UnreadPage {
        body,
        _unread: unread,
    };
    json_response(StatusCode::OK, Bytes::from_owner(page))
}

/// Reads `after` and `limit` from a query string, and nothing else.
///
/// Both are plain decimal numbers. A repeated name, an unknown name, a sign,
/// an empty value or a `limit` of zero or above [`MAX_PAGE_RECORDS`] is
/// refused rather than corrected, so that a caller's mistake is not turned
/// into a different read.
fn parse_read_query(query: Option<&str>) -> Option<(u64, usize)> {
    let mut after: Option<u64> = None;
    let mut limit: Option<usize> = None;
    for pair in query
        .unwrap_or("")
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        let (name, value) = pair.split_once('=')?;
        if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        match name {
            "after" if after.is_none() => after = Some(value.parse().ok()?),
            "limit" if limit.is_none() => limit = Some(value.parse().ok()?),
            _ => return None,
        }
    }
    let limit = limit.unwrap_or(DEFAULT_READ_LIMIT);
    if limit == 0 || limit > MAX_PAGE_RECORDS {
        return None;
    }
    Some((after.unwrap_or(0), limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_limits_do_not_retain_a_history_of_retired_readers() {
        let mut readers = ReaderPages::default();
        let first = SpiffeId::parse("spiffe://wal.test/ns/audit/sa/first").unwrap();
        let held: Vec<_> = (0..MAX_UNREAD_PAGES)
            .map(|_| readers.take(&first).unwrap())
            .collect();
        for n in 0..100 {
            let other =
                SpiffeId::parse(&format!("spiffe://wal.test/ns/audit/sa/reader-{n}")).unwrap();
            drop(readers.take(&other).unwrap());
            assert_eq!(readers.0.len(), 2);
        }
        assert!(readers.take(&first).is_none());
        drop(held);
        assert!(readers.take(&first).is_some());
        assert_eq!(readers.0.len(), 1);
    }

    #[test]
    fn a_query_with_both_numbers_is_read() {
        assert_eq!(parse_read_query(Some("after=7&limit=20")), Some((7, 20)));
        assert_eq!(parse_read_query(Some("limit=20&after=7")), Some((7, 20)));
    }

    #[test]
    fn a_query_without_numbers_reads_from_the_start_with_the_default_limit() {
        assert_eq!(parse_read_query(None), Some((0, DEFAULT_READ_LIMIT)));
        assert_eq!(parse_read_query(Some("")), Some((0, DEFAULT_READ_LIMIT)));
    }

    #[test]
    fn a_query_that_is_not_exactly_the_two_numbers_is_refused() {
        for query in [
            "after=-1",
            "after=+1",
            "after=",
            "after=1&after=2",
            "limit=0",
            "limit=501",
            "limit=1.5",
            "after=0x10",
            "after=1&unknown=2",
            "after",
            "after=99999999999999999999999",
        ] {
            assert_eq!(parse_read_query(Some(query)), None, "{query}");
        }
    }

    #[test]
    fn the_largest_page_is_allowed() {
        assert_eq!(
            parse_read_query(Some("limit=500")),
            Some((0, MAX_PAGE_RECORDS))
        );
    }

    #[test]
    fn a_statement_a_minute_from_now_is_accepted_and_one_beyond_is_not() {
        let now = UnixMillis(1_800_000_000_000);
        let beyond = MAX_STATEMENT_SKEW + Duration::from_millis(1);
        assert!(!outside_window(
            now.plus(MAX_STATEMENT_SKEW),
            now,
            MAX_STATEMENT_SKEW
        ));
        assert!(!outside_window(
            now.minus(MAX_STATEMENT_SKEW),
            now,
            MAX_STATEMENT_SKEW
        ));
        assert!(outside_window(now.plus(beyond), now, MAX_STATEMENT_SKEW));
        assert!(outside_window(now.minus(beyond), now, MAX_STATEMENT_SKEW));
    }

    #[test]
    fn a_longer_past_window_never_lengthens_the_future_one() {
        let now = UnixMillis(1_800_000_000_000);
        let beyond = MAX_STATEMENT_SKEW + Duration::from_millis(1);
        let horizon = OUTCOME_RECOVERY_HORIZON;
        assert!(!outside_window(now.minus(horizon), now, horizon));
        assert!(outside_window(
            now.minus(horizon + Duration::from_millis(1)),
            now,
            horizon
        ));
        assert!(!outside_window(now.plus(MAX_STATEMENT_SKEW), now, horizon));
        assert!(outside_window(now.plus(beyond), now, horizon));
    }
}
