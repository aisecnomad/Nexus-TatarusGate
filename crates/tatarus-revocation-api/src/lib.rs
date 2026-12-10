//! Read-only revocation distribution across a mutual TLS 1.3 connection.
//!
//! The deployment supplies the exact SPIFFE readers from its verified
//! policy. The service authorizes that TLS identity before reading the
//! request. The replica verifies each record and heartbeat with its
//! independently pinned keys. A pull also binds the proof to its challenge.

use std::collections::BTreeSet;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{Either, Full, channel::Channel};
use hyper::body::Incoming;
use serde::de::DeserializeOwned;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::limits::delegation::TREE_MAX_TTL;
use tatarus_core::{Reason, Refusal, SpiffeId, Stage, TraceId};
use tatarus_crypto::random::random_array;
use tatarus_net::{
    BodyError, PeerIdentity, ServerLimits, ServerTls, ShutdownReport, json_response,
    read_limited_within, strip_untrusted_headers,
};
use tatarus_revocation_state::revocation::{
    Authority, HARD_STALE_AT, Head, PullRequest, SnapshotRequest, TREE_CEILING_MS, unix_ms,
};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout_at};

mod client;
mod policy;
mod stream;

pub use client::{DistributionClient, ReadError, Subscription};
pub use policy::{ReaderPolicy, ReaderPolicyError};

type DistributionBody = Either<Full<Bytes>, Channel<Bytes, io::Error>>;

/// POST a signed-journal cursor and the replica's fresh challenge here.
pub const PULL_PATH: &str = "/v1/revocations/pull";
/// POST a verified journal head here to start a JSON sequence subscription.
pub const STREAM_PATH: &str = "/v1/revocations/stream";
/// POST an empty object here for the authority's current signed snapshot of
/// the effective set, to resume a replica whose head the authority rejected.
pub const SNAPSHOT_PATH: &str = "/v1/revocations/snapshot";
/// Content type for a sequence of RFC 7464 framed JSON events.
pub const STREAM_CONTENT_TYPE: &str = "application/json-seq";

// The revocation crates cannot depend on `tatarus-core`, so the tree lifetime
// ceiling that bounds a kill's expiry and the hard-stale age of a replica's
// copy are pinned to the specification's limit here.
const _: () = {
    assert!(TREE_CEILING_MS as u128 == TREE_MAX_TTL.as_millis());
    assert!(HARD_STALE_AT.as_millis() == TREE_MAX_TTL.as_millis());
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);
const HEADER_TIMEOUT: Duration = Duration::from_millis(1250);
const MAX_ACTIVE_PULLS: usize = 64;
const REQUEST_LIMITS: Limits = Limits {
    max_bytes: 8 * 1024,
    ..Limits::DEFAULT
};

struct Distribution {
    authority: Arc<Mutex<Authority>>,
    readers: BTreeSet<SpiffeId>,
    slots: Arc<Semaphore>,
    subscriptions: Option<stream::Subscriptions>,
}

/// Serve bounded revocation pulls and snapshots until shutdown.
///
/// Supply exact reader identities from verified deployment policy. All
/// connections authenticate with the provided TLS configuration. The
/// service shares the authority with its writer and drops the journal
/// lock before encoding or sending a reply. A disconnected reader's
/// running snapshot keeps its concurrency permit until it finishes.
pub async fn serve_pull<S>(
    listener: TcpListener,
    tls: ServerTls,
    authority: Arc<Mutex<Authority>>,
    readers: BTreeSet<SpiffeId>,
    shutdown: S,
) -> ShutdownReport
where
    S: Future<Output = ()>,
{
    serve(listener, tls, authority, readers, None, shutdown).await
}

/// Serve signed journal pulls and subscriptions until shutdown.
///
/// The writer signals `updates` after committing an entry durably. The
/// subscription checks the journal at least once a second while connected,
/// even if a commit notification is missed. Readers authenticate and resume
/// from a verified head before receiving an event. A slow subscriber holds
/// at most one buffered event and is disconnected after a send deadline.
pub async fn serve_distribution<S>(
    listener: TcpListener,
    tls: ServerTls,
    authority: Arc<Mutex<Authority>>,
    readers: BTreeSet<SpiffeId>,
    updates: watch::Receiver<()>,
    shutdown: S,
) -> ShutdownReport
where
    S: Future<Output = ()>,
{
    serve(listener, tls, authority, readers, Some(updates), shutdown).await
}

async fn serve<S>(
    listener: TcpListener,
    tls: ServerTls,
    authority: Arc<Mutex<Authority>>,
    readers: BTreeSet<SpiffeId>,
    updates: Option<watch::Receiver<()>>,
    shutdown: S,
) -> ShutdownReport
where
    S: Future<Output = ()>,
{
    let (closing, closed) = watch::channel(());
    let state = Arc::new(Distribution {
        authority,
        readers,
        slots: Arc::new(Semaphore::new(MAX_ACTIVE_PULLS)),
        subscriptions: updates.map(|updates| stream::Subscriptions::new(updates, closed)),
    });
    let limits = ServerLimits {
        request_timeout: HEADER_TIMEOUT,
        ..ServerLimits::default()
    };
    let handle = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
        let state = state.clone();
        async move { handle(request, &peer, &state).await }
    };
    let shutdown = async move {
        shutdown.await;
        closing.send_replace(());
    };
    tatarus_net::serve(listener, tls, limits, handle, shutdown).await
}

async fn handle(
    mut request: Request<Incoming>,
    peer: &PeerIdentity,
    state: &Distribution,
) -> Response<DistributionBody> {
    if !state.readers.contains(peer.spiffe_id()) {
        return refuse(Reason::RouteForbidden, Stage::Admit);
    }
    strip_untrusted_headers(request.headers_mut(), &[]);
    if request.method() != Method::POST || request.uri().query().is_some() {
        return refuse(Reason::UnsupportedOperation, Stage::Validate);
    }
    let deadline = Instant::now()
        .checked_add(REQUEST_TIMEOUT)
        .unwrap_or_else(Instant::now);
    match request.uri().path() {
        PULL_PATH => match read_json(request, deadline).await {
            Ok(request) => pull_page(request, state, deadline).await,
            Err((reason, stage)) => refuse(reason, stage),
        },
        SNAPSHOT_PATH => match read_json::<SnapshotRequest>(request, deadline).await {
            Ok(_) => snapshot(state, deadline).await,
            Err((reason, stage)) => refuse(reason, stage),
        },
        STREAM_PATH => {
            let Some(subscriptions) = &state.subscriptions else {
                return refuse(Reason::UnsupportedOperation, Stage::Validate);
            };
            match read_json::<Head>(request, deadline).await {
                Ok(head) => {
                    subscriptions
                        .open(peer.spiffe_id(), &state.authority, head, deadline)
                        .await
                }
                Err((reason, stage)) => refuse(reason, stage),
            }
        }
        _ => refuse(Reason::UnsupportedOperation, Stage::Validate),
    }
}

async fn read_json<T: DeserializeOwned>(
    request: Request<Incoming>,
    deadline: Instant,
) -> Result<T, (Reason, Stage)> {
    let is_json = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|content| content.to_str().ok())
        .and_then(|content| content.split(';').next())
        .is_some_and(|content| content.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err((Reason::MalformedRequest, Stage::Validate));
    }

    let body =
        match read_limited_within(request.into_body(), REQUEST_LIMITS.max_bytes, deadline).await {
            Ok(body) => body,
            Err(BodyError::TooLarge { .. }) => return Err((Reason::TooLarge, Stage::Validate)),
            Err(BodyError::Read(_)) => return Err((Reason::MalformedRequest, Stage::Validate)),
            Err(BodyError::DeadlineExceeded) => {
                return Err((Reason::DependencyUnavailable, Stage::VerifyTokens));
            }
        };
    parse_as(&body, &REQUEST_LIMITS).map_err(|_| (Reason::MalformedRequest, Stage::Validate))
}

/// Acquires the revocation authority mutex, recovering from poisoning rather
/// than permanently blackholing distribution reads/streams.
///
/// # Invariants
/// `Authority::commit_entry` durably appends to the signed revocation journal
/// before performing only panic-free in-memory updates (`saturating_add`,
/// `BTreeMap::insert`, `Vec::push`), and revocations are strictly append-only
/// and monotonic. Recovering a poisoned guard preserves fail-closed serving
/// from consistent `entries`/`revoked` state.
pub(crate) fn lock_authority(authority: &Mutex<Authority>) -> MutexGuard<'_, Authority> {
    authority.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn pull_page(
    request: PullRequest,
    state: &Distribution,
    deadline: Instant,
) -> Response<DistributionBody> {
    let Ok(permit) = state.slots.clone().try_acquire_owned() else {
        return refuse(Reason::Overloaded, Stage::Admit);
    };
    let authority = state.authority.clone();
    let snapshot = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let page = lock_authority(&authority)
            .pull_page(&request)
            .map_err(|_| ())?;
        page.as_ref()
            .map(canonical_bytes_of)
            .transpose()
            .map_err(|_| ())
    });
    match timeout_at(deadline, snapshot).await {
        Ok(Ok(Ok(Some(document)))) => json_response(StatusCode::OK, document).map(Either::Left),
        Ok(Ok(Ok(None))) => refuse(Reason::StaleFreshness, Stage::VerifyTokens),
        _ => refuse(Reason::DependencyUnavailable, Stage::VerifyTokens),
    }
}

/// Serve the authority's current snapshot. It is signed and encoded at most
/// once per cadence or head change ([`Authority::current_snapshot_bytes`]),
/// so a burst of resyncing replicas does not cost a signing or an encoding
/// each: every response shares the held bytes, which can approach
/// [`MAX_SNAPSHOT_BYTES`](tatarus_revocation_state::revocation::MAX_SNAPSHOT_BYTES).
/// The journal lock is held only to take a reference, and the pull permits
/// bound the concurrency.
async fn snapshot(state: &Distribution, deadline: Instant) -> Response<DistributionBody> {
    let Ok(permit) = state.slots.clone().try_acquire_owned() else {
        return refuse(Reason::Overloaded, Stage::Admit);
    };
    let authority = state.authority.clone();
    let document = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let now = unix_ms().map_err(|_| ())?;
        lock_authority(&authority)
            .current_snapshot_bytes(now)
            .map_err(|_| ())
    });
    match timeout_at(deadline, document).await {
        Ok(Ok(Ok(document))) => {
            json_response(StatusCode::OK, Bytes::from_owner(document)).map(Either::Left)
        }
        _ => refuse(Reason::DependencyUnavailable, Stage::VerifyTokens),
    }
}

fn refuse(reason: Reason, stage: Stage) -> Response<DistributionBody> {
    let trace_id = random_array::<16>().ok().and_then(|bytes| {
        let value = u128::from_be_bytes(bytes).max(1);
        TraceId::parse(&format!("{value:032x}")).ok()
    });
    let refusal = Refusal {
        trace_id,
        ..Refusal::new(reason, stage)
    };
    let status =
        StatusCode::from_u16(refusal.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = json_response(status, canonical_bytes_of(&refusal).unwrap_or_default());
    if let Some(seconds) = refusal.retry_after_secs
        && let Ok(header) = HeaderValue::from_str(&seconds.to_string())
    {
        response.headers_mut().insert(RETRY_AFTER, header);
    }
    response.map(Either::Left)
}
