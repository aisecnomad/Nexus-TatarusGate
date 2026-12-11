//! HTTPS ingress for independently verified discovery evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header::CONTENT_TYPE};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_core::{Clock, Namespace, ScopeName, SpiffeId, TrustTier, UnixMillis};
use tatarus_net::{PeerIdentity, empty_response, read_limited_within};
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout_at};

use crate::{EvidenceError, MAX_ENVELOPE};

use super::{LedgerError, PostgresLedger, ScannerPin, Snapshot, verify};

const PATH: &str = "/v1/findings";
const DEADLINE: Duration = Duration::from_millis(750);

/// Current state from the controller's independent mesh and Registry sources.
pub struct MeshEvidence {
    /// Exact tenant of the approved configuration.
    pub tenant: Namespace,
    /// Exact scope of the inventory and mesh observations.
    pub scope: ScopeName,
    /// Current approved inventory generation.
    pub generation: u64,
    /// Time of the independently authenticated mesh sample.
    pub sampled_at: UnixMillis,
    /// Reviewed Registry identities and trust tiers.
    pub approved: BTreeMap<SpiffeId, TrustTier>,
    /// Protected identities exempt from automatic discovery holds.
    pub platform: BTreeSet<SpiffeId>,
    /// Independently attested mesh identities.
    pub mesh: BTreeSet<SpiffeId>,
    /// Number of approved backends in the declared scope.
    pub backend_count: usize,
}

/// Trust domain for independently verified Registry and mesh evidence. Do not
/// implement this using the scanner report or its credentials.
pub trait MeshSource: Send + Sync {
    /// Resolve current authenticated evidence for this configured scope.
    fn load(
        &self,
        tenant: &Namespace,
        scope: &ScopeName,
    ) -> impl Future<Output = Result<MeshEvidence, LedgerError>> + Send;
}

/// Serves a single independently enrolled scanner and scope.
pub struct Findings<S, C> {
    ledger: Mutex<PostgresLedger>,
    pin: ScannerPin,
    tenant: Namespace,
    source: S,
    clock: C,
}

impl<S: MeshSource, C: Clock> Findings<S, C> {
    /// Binds the writer to the declared scanner workload and namespace.
    ///
    /// # Errors
    /// Refuses a scanner without a namespace or an invalid signing window.
    pub fn new(
        ledger: PostgresLedger,
        pin: ScannerPin,
        source: S,
        clock: C,
    ) -> Result<Self, EvidenceError> {
        let tenant = pin.identity.namespace().ok_or(EvidenceError::Scope)?;
        if pin.signer.valid_from >= pin.signer.valid_until {
            return Err(EvidenceError::Scope);
        }
        Ok(Self {
            ledger: Mutex::new(ledger),
            pin,
            tenant,
            source,
            clock,
        })
    }

    /// Authenticates the mTLS peer before reading bytes and returns 204 only
    /// after durably applying the verified report and its replay watermark.
    pub async fn handle(
        &self,
        request: Request<Incoming>,
        peer: &PeerIdentity,
    ) -> Response<Full<Bytes>> {
        if peer.spiffe_id() != &self.pin.identity || peer.is_expired_at(self.clock.now()) {
            return empty_response(StatusCode::FORBIDDEN);
        }
        if request.method() != Method::POST
            || request.uri().path_and_query().map(|value| value.as_str()) != Some(PATH)
        {
            return empty_response(StatusCode::NOT_FOUND);
        }
        if request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            != Some("application/json")
        {
            return empty_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let Some(deadline) = Instant::now().checked_add(DEADLINE) else {
            return empty_response(StatusCode::SERVICE_UNAVAILABLE);
        };
        let Ok(body) = read_limited_within(request.into_body(), MAX_ENVELOPE, deadline).await
        else {
            return empty_response(StatusCode::BAD_REQUEST);
        };
        let started = self.clock.now();
        let Ok(report) = verify(&body, peer.spiffe_id(), &self.pin, started) else {
            return empty_response(StatusCode::FORBIDDEN);
        };
        let apply = async {
            let evidence = self.source.load(&self.tenant, &self.pin.scope).await?;
            let mut ledger = self.ledger.lock().await;
            let now = self.clock.now();
            if evidence.tenant != self.tenant
                || evidence.scope != self.pin.scope
                || now < started
                || peer.is_expired_at(now)
            {
                return Err(EvidenceError::Scope.into());
            }
            let snapshot = Snapshot {
                tenant: &evidence.tenant,
                scope: &evidence.scope,
                generation: evidence.generation,
                mesh_sampled_at: evidence.sampled_at,
                approved: &evidence.approved,
                platform: &evidence.platform,
                mesh: &evidence.mesh,
                backend_count: evidence.backend_count,
            };
            ledger.record(report, &snapshot, now).await?;
            Ok(())
        };
        empty_response(match timeout_at(deadline, apply).await {
            Ok(Ok(())) => StatusCode::NO_CONTENT,
            Ok(Err(LedgerError::Evidence(_))) => StatusCode::FORBIDDEN,
            Ok(Err(LedgerError::Unavailable)) | Err(_) => StatusCode::SERVICE_UNAVAILABLE,
        })
    }
}
