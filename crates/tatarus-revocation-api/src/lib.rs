//! Read-only revocation distribution across a mutual TLS 1.3 connection.
//!
//! The deployment supplies the exact SPIFFE readers from its verified
//! policy. The service authorizes that TLS identity before reading the
//! request. Every returned record and freshness proof is still verified at
//! the replica against its independently pinned keys and current challenge.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Reason, Refusal, SpiffeId, Stage, TraceId};
use tatarus_crypto::random::random_array;
use tatarus_net::{
    BodyError, PeerIdentity, ServerLimits, ServerTls, ShutdownReport, json_response,
    read_limited_within, strip_untrusted_headers,
};
use tatarus_revocation_state::revocation::{Authority, PullRequest};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::Instant;

/// POST a signed-journal cursor and the replica's fresh challenge here.
pub const PULL_PATH: &str = "/v1/revocations/pull";

const PULL_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_ACTIVE_PULLS: usize = 64;
const REQUEST_LIMITS: Limits = Limits {
    max_bytes: 8 * 1024,
    ..Limits::DEFAULT
};

struct Distribution {
    authority: Arc<Mutex<Authority>>,
    readers: BTreeSet<SpiffeId>,
    slots: Arc<Semaphore>,
}

/// Serve bounded revocation pulls until shutdown.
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
    let state = Arc::new(Distribution {
        authority,
        readers,
        slots: Arc::new(Semaphore::new(MAX_ACTIVE_PULLS)),
    });
    let limits = ServerLimits {
        request_timeout: PULL_TIMEOUT,
        ..ServerLimits::default()
    };
    let handle = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
        let state = state.clone();
        async move { pull(request, &peer, &state).await }
    };
    tatarus_net::serve(listener, tls, limits, handle, shutdown).await
}

async fn pull(
    mut request: Request<Incoming>,
    peer: &PeerIdentity,
    state: &Distribution,
) -> Response<Full<Bytes>> {
    if !state.readers.contains(peer.spiffe_id()) {
        return refuse(Reason::RouteForbidden, Stage::Admit);
    }
    strip_untrusted_headers(request.headers_mut(), &[]);
    if request.method() != Method::POST
        || request.uri().path() != PULL_PATH
        || request.uri().query().is_some()
    {
        return refuse(Reason::UnsupportedOperation, Stage::Validate);
    }
    let is_json = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|content| content.to_str().ok())
        .and_then(|content| content.split(';').next())
        .is_some_and(|content| content.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return refuse(Reason::MalformedRequest, Stage::Validate);
    }

    let deadline = Instant::now()
        .checked_add(PULL_TIMEOUT)
        .unwrap_or_else(Instant::now);
    let body =
        match read_limited_within(request.into_body(), REQUEST_LIMITS.max_bytes, deadline).await {
            Ok(body) => body,
            Err(BodyError::TooLarge { .. }) => return refuse(Reason::TooLarge, Stage::Validate),
            Err(BodyError::Read(_)) => return refuse(Reason::MalformedRequest, Stage::Validate),
            Err(BodyError::DeadlineExceeded) => {
                return refuse(Reason::DependencyUnavailable, Stage::VerifyTokens);
            }
        };
    let Ok(request) = parse_as::<PullRequest>(&body, &REQUEST_LIMITS) else {
        return refuse(Reason::MalformedRequest, Stage::Validate);
    };
    let Ok(permit) = state.slots.clone().try_acquire_owned() else {
        return refuse(Reason::Overloaded, Stage::Admit);
    };
    let authority = state.authority.clone();
    let snapshot = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let page = authority
            .lock()
            .map_err(|_| ())?
            .pull_page(&request)
            .map_err(|_| ())?;
        page.as_ref()
            .map(canonical_bytes_of)
            .transpose()
            .map_err(|_| ())
    })
    .await;
    match snapshot {
        Ok(Ok(Some(document))) => json_response(StatusCode::OK, document),
        Ok(Ok(None)) => refuse(Reason::StaleFreshness, Stage::VerifyTokens),
        Ok(Err(())) | Err(_) => refuse(Reason::DependencyUnavailable, Stage::VerifyTokens),
    }
}

fn refuse(reason: Reason, stage: Stage) -> Response<Full<Bytes>> {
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
    response
}
