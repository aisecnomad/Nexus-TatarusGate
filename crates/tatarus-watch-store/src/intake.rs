//! Authorization on both ends of the off-path compliance copy.
//! Run the sender on an isolated queue. Never return delivery or matching
//! status to the originating request, its receipts, or its telemetry.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tatarus_canon::parse_as;
use tatarus_core::{Clock, Namespace, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::{PublicKey, dsse, sha256};
use tatarus_inspection::{
    DataClass, DomainMatrix, MAX_NORMALIZE_BYTES, ProcessingDomain, WatchList,
};
use tatarus_net::PeerIdentity;

use super::{Custody, GRANT_LIMITS, IndexedAlert, MAX_GRANT_LIFE, Recorder, WatchError};

/// Separate DSSE purpose, never interchangeable with search or key retirement.
pub const COPY_TYPE: &str = "application/vnd.tatarusgate.watch.copy.v1+json";

/// The independent copy authority signs this metadata over the exact original
/// UTF-8 bytes. It must derive all classes and identity from trusted state.
/// Neither this object nor its digest belongs in general-purpose telemetry.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyGrant {
    /// Tenant of the authenticated tree.
    pub tenant: Namespace,
    /// Allowed publisher workload.
    pub sender: SpiffeId,
    /// Exact control-room receiver.
    pub receiver: SpiffeId,
    /// Reviewed destination and jurisdiction.
    pub domain: ProcessingDomain,
    /// Complete, nonempty carried class set.
    pub classes: BTreeSet<DataClass>,
    /// Independent opaque identifier stable across retries.
    pub copy_id: Sha256Digest,
    /// Opaque subject association.
    pub subject: Sha256Digest,
    /// Digest of the unmodified copy.
    pub content: Sha256Digest,
    /// Inclusive start.
    pub issued_at: UnixMillis,
    /// Exclusive expiry including storage admission.
    pub expires_at: UnixMillis,
}

/// Immutable route installed from trusted configuration on each end.
/// The receiver uses its own current policy and never trusts sender checks.
pub struct CopyRoute {
    /// Tenant permitted to use the route.
    pub tenant: Namespace,
    /// Authenticated sender pin.
    pub sender: SpiffeId,
    /// Authenticated receiver pin.
    pub receiver: SpiffeId,
    /// Local domain pin, including retention and isolation tier.
    pub domain: ProcessingDomain,
    /// Pinned independent copy-authority key.
    pub authority: PublicKey,
}

/// Trusted, connection-bound publisher inside the isolated compliance queue.
/// The peer must come from this connection's handshake. Never reconnect or
/// redirect inside [`Self::send`]. Retry through [`CopyRoute::forward`] instead.
pub trait CopyDestination {
    /// Identity of the receiver on this live connection.
    fn peer(&self) -> &PeerIdentity;

    /// Deliver the authorized bytes over the connection that supplied [`Self::peer`].
    ///
    /// # Errors
    /// Any change of peer or loss of the transport refuses delivery.
    fn send(&mut self, signed: &[u8], text: &str) -> Result<(), WatchError>;
}

impl CopyRoute {
    fn verify(
        &self,
        matrix: &DomainMatrix,
        signed: &[u8],
        text: &str,
        now: UnixMillis,
    ) -> Result<CopyGrant, WatchError> {
        if text.len() > MAX_NORMALIZE_BYTES
            || self.sender == self.receiver
            || self.domain.id.is_empty()
            || self.domain.jurisdiction.is_empty()
            || matrix.domain(&self.domain.id) != Some(&self.domain)
        {
            return Err(WatchError::Denied);
        }
        let envelope: dsse::Envelope =
            parse_as(signed, &GRANT_LIMITS).map_err(|_| WatchError::Denied)?;
        if envelope.payload_type != COPY_TYPE {
            return Err(WatchError::Denied);
        }
        let proof = dsse::verify(
            &envelope,
            &|id| (id == &self.authority.key_id()).then(|| self.authority.clone()),
            4096,
        )
        .map_err(|_| WatchError::Denied)?;
        let grant: CopyGrant =
            parse_as(proof.payload(), &GRANT_LIMITS).map_err(|_| WatchError::Denied)?;
        if grant.tenant != self.tenant
            || grant.sender != self.sender
            || grant.receiver != self.receiver
            || grant.domain != self.domain
            || grant.classes.is_empty()
            || grant.issued_at > now
            || grant.expires_at <= now
            || grant.expires_at > grant.issued_at.plus(MAX_GRANT_LIFE)
            || matrix
                .check_allowed(&grant.classes, &self.domain.id)
                .is_err()
            || grant.content != sha256(text.as_bytes())
        {
            return Err(WatchError::Denied);
        }
        Ok(grant)
    }

    /// Releases only the verified bytes to the authenticated receiver's
    /// bounded transport. Check the signed classes against the current tree
    /// as well as the destination policy before the first byte leaves.
    ///
    /// # Errors
    /// A stale or mismatched route, identity, label or grant refuses delivery.
    pub fn forward(
        &self,
        destination: &mut impl CopyDestination,
        clock: &dyn Clock,
        policy: (&DomainMatrix, &BTreeSet<DataClass>),
        signed: &[u8],
        text: &str,
    ) -> Result<(), WatchError> {
        let now = clock.now();
        let (matrix, carried) = policy;
        let grant = self.verify(matrix, signed, text, now)?;
        let peer = destination.peer();
        let release = clock.now();
        if peer.spiffe_id() != &self.receiver
            || release < peer.not_before()
            || peer.is_expired_at(release)
            || release < now
            || release >= grant.expires_at
            // An explicitly classified public copy can originate in a tree
            // with no carried labels. Never infer public from missing evidence.
            || (carried.is_empty() && grant.classes != BTreeSet::from([DataClass::Public]))
            || !carried.is_subset(&grant.classes)
        {
            return Err(WatchError::Denied);
        }
        destination.send(signed, text)
    }
}

/// Private control-room worker. Only this side needs the watch list.
/// The recorder authenticates the sender again at transaction admission.
pub struct Intake<K> {
    route: CopyRoute,
    recorder: Recorder<K>,
    list: WatchList,
}

impl<K: Custody> Intake<K> {
    /// Bind the worker to its authenticated local identity and store scope.
    ///
    /// # Errors
    /// Refuses a route for another tenant, jurisdiction, sender or service.
    pub fn new(
        local: &SpiffeId,
        route: CopyRoute,
        recorder: Recorder<K>,
        list: WatchList,
    ) -> Result<Self, WatchError> {
        if local != &route.receiver
            || recorder.collector != route.sender
            || recorder.schedule.tenant != route.tenant
            || recorder.schedule.jurisdiction.as_str() != route.domain.jurisdiction
        {
            return Err(WatchError::Denied);
        }
        if let Some(approved) = &recorder.schedule.review
            && approved.review.copy_route != route.commitment()?
        {
            return Err(WatchError::Denied);
        }
        Ok(Self {
            route,
            recorder,
            list,
        })
    }

    /// Consume an independently delivered message. Returns no match count or
    /// content. This result is private to the isolated compliance worker.
    ///
    /// # Errors
    /// Refuses unauthorized traffic before matching. Page compliance privately
    /// for every error, including an unavailable list or unconfirmed commit.
    /// Keep failures and retries off the originating request path.
    pub async fn consume(
        &self,
        source: &PeerIdentity,
        clock: &dyn Clock,
        matrix: &DomainMatrix,
        signed: &[u8],
        text: &str,
    ) -> Result<(), WatchError> {
        let now = clock.now();
        if source.spiffe_id() != &self.route.sender
            || now < source.not_before()
            || source.is_expired_at(now)
        {
            return Err(WatchError::Denied);
        }
        let grant = self.route.verify(matrix, signed, text, now)?;
        let verified = clock.now();
        if verified < now || verified >= grant.expires_at || source.is_expired_at(verified) {
            return Err(WatchError::Denied);
        }
        // The short review query must finish before matching. Do not keep
        // the recorder mutex, a review row lock or a DB timeout across the
        // scan. A replacement review can take effect while the scan runs.
        self.recorder.check_before_match().await?;
        let matching = clock.now();
        if matching < verified || matching >= grant.expires_at || source.is_expired_at(matching) {
            return Err(WatchError::Denied);
        }
        let events: Vec<_> = self
            .list
            .match_copy_at(matching, grant.copy_id, text)
            .map_err(|_| WatchError::Unavailable)?
            .into_iter()
            .map(|alert| IndexedAlert {
                subject: grant.subject,
                alert,
            })
            .collect();
        self.recorder
            .record_before(source, clock, &events, matching, grant.expires_at)
            .await
    }
}
