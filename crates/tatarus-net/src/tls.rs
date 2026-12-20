//! Mutual TLS 1.3 configurations in which a peer is known by the SPIFFE ID in
//! its certificate and by nothing else.
//!
//! Both configurations read the current [`WorkloadIdentity`] from an
//! [`IdentitySource`] at every handshake: the certificate this side presents
//! and the trust bundle the other side is verified against. Rotating either
//! therefore needs no new configuration and no restart.
//!
//! [`WorkloadIdentity`]: crate::identity::WorkloadIdentity

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ParsedCertificate, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::time_provider::TimeProvider;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, OtherError, PeerIncompatible,
    SignatureScheme,
};
use tatarus_core::{Clock, Sha256Digest, SpiffeId, TrustDomain, UnixMillis};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::identity::{IdentitySource, WorkloadIdentity};
use crate::peer::{PeerIdentity, PeerIdentityError};

/// The ALPN protocol identifier of HTTP/2.
pub(crate) const ALPN_H2: &[u8] = b"h2";
/// The ALPN protocol identifier of HTTP/1.1.
pub(crate) const ALPN_HTTP11: &[u8] = b"http/1.1";

/// The cryptographic provider every configuration in this crate uses.
///
/// It is passed explicitly instead of being installed as the process default,
/// so that what this crate negotiates does not depend on what some other part
/// of the process installed.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .clone()
}

/// Whether the provider actually configured for TatarusGate TLS uses only
/// algorithms the linked rustls FIPS provider marks as approved.
#[cfg(feature = "fips")]
#[must_use]
pub fn fips_provider_enabled() -> bool {
    provider().fips()
}

/// Which HTTP version a TLS session negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// HTTP/1.1: the peer negotiated it, or negotiated nothing.
    Http1,
    /// HTTP/2.
    Http2,
}

impl Protocol {
    fn negotiated(alpn: Option<&[u8]>) -> Self {
        if alpn == Some(ALPN_H2) {
            Self::Http2
        } else {
            Self::Http1
        }
    }
}

/// Which clients a listener accepts, beyond a valid certificate chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTlsPolicy {
    /// The trust domains a client's SPIFFE ID may be in. Never empty.
    pub allowed_trust_domains: BTreeSet<TrustDomain>,
    /// Whether a client certificate must carry a pod instance. Set where the
    /// caller is a workload whose pod the gateway binds to; clear where
    /// callers include services that have none.
    pub require_pod_uid: bool,
}

impl ServerTlsPolicy {
    fn check(&self, peer: &PeerIdentity) -> Result<(), PeerIdentityError> {
        let trust_domain = peer.spiffe_id().trust_domain();
        if !self
            .allowed_trust_domains
            .iter()
            .any(|allowed| allowed.as_str() == trust_domain)
        {
            return Err(PeerIdentityError::TrustDomainNotAllowed);
        }
        if self.require_pod_uid && peer.pod_uid().is_none() {
            return Err(PeerIdentityError::PodUidRequired);
        }
        Ok(())
    }
}

/// Which server a client is willing to talk to.
///
/// A server is pinned by SPIFFE ID. Its DNS names and its network address are
/// not consulted (Architecture specification, "Identity and trust", identity
/// rule 5).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ExpectedServer {
    /// Exactly this SPIFFE ID.
    Exact(SpiffeId),
    /// Any one of these SPIFFE IDs. Never empty.
    AnyOf(BTreeSet<SpiffeId>),
}

impl ExpectedServer {
    /// Whether `id` is an expected server.
    #[must_use]
    pub fn matches(&self, id: &SpiffeId) -> bool {
        match self {
            Self::Exact(expected) => expected == id,
            Self::AnyOf(expected) => expected.contains(id),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Exact(_) => false,
            Self::AnyOf(expected) => expected.is_empty(),
        }
    }
}

/// Why a TLS configuration could not be built.
#[derive(Debug, thiserror::Error)]
pub enum TlsConfigError {
    /// The policy allows no trust domain, so no client could ever connect.
    #[error("the set of allowed trust domains is empty")]
    NoAllowedTrustDomains,
    /// The set of expected servers is empty, so no server could ever match.
    #[error("the set of expected servers is empty")]
    NoExpectedServer,
    /// The TLS library refused the configuration.
    #[error("the TLS library refused the configuration")]
    Rustls(#[source] rustls::Error),
}

/// Why a TLS handshake did not produce an authenticated connection.
///
/// Every variant means that no application data was exchanged.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    /// The peer's certificate chain is valid and its names break one of this
    /// crate's identity rules.
    #[error("the peer's identity was refused")]
    Identity(#[source] PeerIdentityError),
    /// The peer's certificate chain did not validate: an unknown issuer, a
    /// bad signature, a certificate outside its validity period, the wrong
    /// key usage.
    #[error("the peer's certificate chain was refused")]
    Certificate(#[source] rustls::Error),
    /// The peer presented no certificate.
    #[error("the peer presented no certificate")]
    NoCertificate,
    /// This workload's own certificate has expired, so it is not presented
    /// and no handshake is attempted.
    #[error("this workload's own certificate has expired or been withdrawn")]
    OwnIdentityExpired,
    /// The peer ended the handshake with a TLS alert.
    #[error("the peer refused the handshake")]
    RefusedByPeer(#[source] rustls::Error),
    /// Any other TLS failure: an unsupported protocol version, a malformed
    /// message, a bad handshake signature.
    #[error("the TLS handshake failed")]
    Tls(#[source] rustls::Error),
    /// The transport failed or closed during the handshake.
    #[error("the transport failed during the TLS handshake")]
    Io(#[source] std::io::Error),
}

impl HandshakeError {
    /// Sorts the error a handshake future returns into the cases a caller
    /// treats differently.
    fn classify(error: std::io::Error) -> Self {
        let tls = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            .cloned();
        let Some(tls) = tls else {
            return Self::Io(error);
        };
        if let rustls::Error::InvalidCertificate(CertificateError::Other(other)) = &tls
            && let Some(identity) = other.0.downcast_ref::<PeerIdentityError>()
        {
            return Self::Identity(identity.clone());
        }
        if matches!(tls, rustls::Error::InvalidCertificate(_)) {
            Self::Certificate(tls)
        } else if matches!(tls, rustls::Error::NoCertificatesPresented) {
            Self::NoCertificate
        } else if matches!(tls, rustls::Error::AlertReceived(_)) {
            Self::RefusedByPeer(tls)
        } else {
            Self::Tls(tls)
        }
    }

    pub(crate) fn server_expired() -> Self {
        Self::Certificate(rustls::Error::InvalidCertificate(CertificateError::Expired))
    }
}

/// Wraps an identity refusal so that it travels through the TLS library and
/// comes back out of the handshake error unchanged.
fn refusal(error: PeerIdentityError) -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(error))))
}

/// The time the TLS library judges certificates against: the injected clock.
#[derive(Debug)]
struct ClockTime(Arc<dyn Clock>);

impl TimeProvider for ClockTime {
    fn current_time(&self) -> Option<UnixTime> {
        unix_time(self.0.now())
    }
}

/// `now` as the TLS library reads time. A moment before 1970 has none, which
/// fails whatever is being judged.
fn unix_time(now: UnixMillis) -> Option<UnixTime> {
    let seconds = u64::try_from(now.as_secs()).ok()?;
    Some(UnixTime::since_unix_epoch(Duration::from_secs(seconds)))
}

/// Presents the current certificate of an [`IdentitySource`], on either side
/// of a handshake.
#[derive(Debug)]
struct CurrentCertificate(Arc<IdentitySource>);

impl ResolvesServerCert for CurrentCertificate {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.presentable()
    }
}

impl ResolvesClientCert for CurrentCertificate {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _signature_schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.0.presentable()
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Verifies a client: the certificate chain first, then the identity rules.
#[derive(Debug)]
struct SpiffeClientVerifier {
    source: Arc<IdentitySource>,
    policy: Arc<ServerTlsPolicy>,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for SpiffeClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    /// A client without a certificate is refused during the handshake.
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    /// No issuer names are sent. They would tell an unauthenticated client
    /// which authorities this listener trusts, and a workload has one
    /// certificate to offer in any case.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let identity = self.source.current();
        // Chain validation is the TLS library's own: signatures, validity
        // period, path constraints and the client-authentication key usage,
        // against the trust bundle in use at this moment.
        identity.verify_client_chain(end_entity, intermediates, now)?;
        // Only a certificate that passed is read for names.
        let peer = PeerIdentity::from_validated_leaf(end_entity).map_err(refusal)?;
        self.policy.check(&peer).map_err(refusal)?;
        // When trust anchors are partitioned by TrustDomain, ensure the peer's
        // certificate chain validates strictly against its own domain's CA (`TG-AUD-007`).
        identity.verify_client_for_domain(
            peer.spiffe_id().trust_domain(),
            end_entity,
            intermediates,
            now,
        )?;
        Ok(ClientCertVerified::assertion())
    }

    /// TLS 1.2 is not offered. Should a configuration ever enable it by
    /// mistake, this refusal is the second lock.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // Proof that the peer holds the certificate's private key. The check
        // is the provider's; nothing here can answer "valid" on its own.
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verifies a server: the certificate chain first, then the identity rules
/// and the pin on the expected SPIFFE ID.
#[derive(Debug)]
struct SpiffeServerVerifier {
    source: Arc<IdentitySource>,
    expected: ExpectedServer,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for SpiffeServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let identity = self.source.current();
        let certificate = ParsedCertificate::try_from(end_entity)?;
        let now_ms = i64::try_from(now.as_secs())
            .ok()
            .map(UnixMillis::from_secs)
            .ok_or(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))?;
        // Signatures, validity period, path constraints and the
        // server-authentication key usage, against anchors that are still
        // inside their own validity window. webpki does not check a trust
        // anchor's `notAfter`, so an expired CA is left out of the store.
        let roots = identity.roots_valid_at(now_ms)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &certificate,
            &roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        // The server name is deliberately not compared with the
        // certificate's DNS names: a name is not an identity. The SPIFFE ID
        // is, and it is pinned here.
        let peer = PeerIdentity::from_validated_leaf(end_entity).map_err(refusal)?;
        if !self.expected.matches(peer.spiffe_id()) {
            return Err(refusal(PeerIdentityError::UnexpectedServer));
        }
        // Enforce per-TrustDomain CA isolation on server certificates too (`TG-AUD-007`).
        let domain_roots =
            identity.roots_for_domain_valid_at(peer.spiffe_id().trust_domain(), now_ms)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &certificate,
            &domain_roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        Ok(ServerCertVerified::assertion())
    }

    /// TLS 1.2 is not offered; see [`SpiffeClientVerifier`].
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The identity of the peer of a finished handshake.
///
/// The certificate chain here is the one the verifier accepted during the
/// handshake, so reading its names and validity bounds again cannot fail; if
/// it does, the connection is refused all the same. Tracking the full
/// presented chain ensures an intermediate CA expiring earlier than the leaf
/// bounds [`PeerIdentity::not_after`] (`N3`).
fn peer_of(certificates: Option<&[CertificateDer<'_>]>) -> Result<PeerIdentity, HandshakeError> {
    let (leaf, intermediates) = certificates
        .and_then(<[CertificateDer<'_>]>::split_first)
        .ok_or(HandshakeError::Identity(PeerIdentityError::NoCertificate))?;
    PeerIdentity::from_validated_chain(leaf, intermediates).map_err(HandshakeError::Identity)
}

/// The server side of mutual TLS, built by [`server_config`].
///
/// The type wraps the TLS library's configuration so that a listener can only
/// be started with one that requires a client certificate and applies the
/// identity rules.
#[derive(Clone)]
pub struct ServerTls {
    config: Arc<rustls::ServerConfig>,
    policy: Arc<ServerTlsPolicy>,
    source: Arc<IdentitySource>,
}

impl ServerTls {
    /// The configuration of the TLS library, for a caller that drives the
    /// handshake itself.
    #[must_use]
    pub fn rustls_config(&self) -> Arc<rustls::ServerConfig> {
        self.config.clone()
    }

    /// Performs the server side of a handshake on `io` and returns the
    /// encrypted stream with the identity the client proved.
    ///
    /// The caller bounds the time this may take.
    ///
    /// # Errors
    /// Returns [`HandshakeError`] when the handshake fails or the client is
    /// refused. No application data has been read or written in that case.
    pub async fn accept<IO>(
        &self,
        io: IO,
    ) -> Result<(tokio_rustls::server::TlsStream<IO>, PeerIdentity), HandshakeError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        if self.source.presentable().is_none() {
            return Err(HandshakeError::OwnIdentityExpired);
        }
        let stream = tokio_rustls::TlsAcceptor::from(self.config.clone())
            .accept(io)
            .await
            .map_err(HandshakeError::classify)?;
        let peer = peer_of(stream.get_ref().1.peer_certificates())?;
        // The verifier applied the policy during the handshake. It is cheap,
        // so it is applied again to the value that is handed on.
        self.policy.check(&peer).map_err(HandshakeError::Identity)?;
        Ok((stream, peer))
    }
}

/// Why a request on a connection that was authenticated earlier is no longer
/// served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lapse {
    /// This listener's own certificate has expired.
    OwnCertificate,
    /// The certificate the peer proved at the handshake has expired.
    PeerCertificate,
    /// The trust bundle was replaced by one that no longer vouches for the
    /// chain the peer proved, or the trust anchor that signed it has expired.
    TrustBundle,
}

#[derive(Debug, Clone, Copy)]
struct VouchState {
    judged_against: Sha256Digest,
    /// Earliest `notAfter` among trust anchors in `judged_against` that were
    /// still valid when the chain was last verified (`N3`). Once `now` passes
    /// this instant, the chain is re-verified so an anchor expiring before the
    /// leaf terminates the connection without disturbing peers signed by a
    /// different, still-valid anchor during rotation.
    next_anchor_expiry: Option<UnixMillis>,
}

/// What vouches for the peer of one connection: the chain it proved at the
/// handshake, and the trust bundle that chain was last judged against.
///
/// A replaced trust bundle is not a reason by itself to stop serving a peer.
/// Rotating authorities starts by adding the next one, and every peer is
/// still vouched for by the authority that signed it. So when the bundle
/// differs from the one the chain was judged against — or when a trust anchor
/// in that bundle reaches its `notAfter` (`N3`) — the chain is judged again
/// against the current bundle: if it still verifies, the connection carries on;
/// if it does not, the authority that vouched for the peer is gone or expired,
/// and the connection lapses for good. A lapse is never undone, so a bundle
/// that comes back does not revive a connection that was already refused.
pub(crate) struct Vouching {
    /// The leaf first, then the intermediates, as the peer sent them.
    chain: Vec<CertificateDer<'static>>,
    state: Mutex<VouchState>,
    withdrawn: AtomicBool,
}

impl Vouching {
    /// `judged_against` is the bundle digest read before the handshake began;
    /// `next_anchor_expiry` is the earliest anchor `notAfter` >= handshake time
    /// for that bundle (`N3`). See [`ServerTls::trust_bundle_digest`].
    pub(crate) fn new(
        chain: Vec<CertificateDer<'static>>,
        judged_against: Sha256Digest,
        next_anchor_expiry: Option<UnixMillis>,
    ) -> Self {
        Self {
            chain,
            state: Mutex::new(VouchState {
                judged_against,
                next_anchor_expiry,
            }),
            withdrawn: AtomicBool::new(false),
        }
    }

    fn next_anchor_expiry(&self) -> Option<UnixMillis> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next_anchor_expiry
    }

    /// Whether the bundle of `identity` still vouches for the chain, judging
    /// the chain again if the bundle changed or a trust anchor in it reached
    /// its `notAfter` (`N3`). `now` is the time the chain is judged at.
    fn holds(&self, identity: &WorkloadIdentity, now: UnixMillis) -> bool {
        if self.withdrawn.load(Ordering::Acquire) {
            return false;
        }
        let current = *identity.trust_bundle_digest();
        // The lock is held through the check so that two callers do not both
        // judge the same chain; the check is a few signatures.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // No remaining unexpired anchor is itself a reason to judge the chain
        // again: webpki would otherwise keep accepting a chain under a CA
        // whose `notAfter` has passed.
        let anchor_elapsed = match state.next_anchor_expiry {
            Some(ends) => now > ends,
            None => true,
        };
        if state.judged_against == current && !anchor_elapsed {
            return true;
        }
        let verifies = match (self.chain.split_first(), unix_time(now)) {
            (Some((leaf, intermediates)), Some(time)) => {
                identity
                    .verify_client_chain(leaf, intermediates, time)
                    .is_ok()
                    && PeerIdentity::from_validated_chain(leaf, intermediates).is_ok_and(|peer| {
                        identity
                            .verify_client_for_domain(
                                peer.spiffe_id().trust_domain(),
                                leaf,
                                intermediates,
                                time,
                            )
                            .is_ok()
                    })
            }
            // No chain, or no time to judge it at: nothing vouches for it.
            _ => false,
        };
        if verifies {
            state.judged_against = current;
            state.next_anchor_expiry = identity.next_anchor_not_after(now);
        } else {
            self.withdrawn.store(true, Ordering::Release);
        }
        verifies
    }
}

/// The trust-bundle digest and earliest unexpired anchor deadline observed
/// together from a single [`WorkloadIdentity`] snapshot before a TLS handshake.
#[derive(Clone, Copy)]
pub(crate) struct TrustSnapshot {
    pub(crate) digest: Sha256Digest,
    pub(crate) next_anchor_expiry: Option<UnixMillis>,
}

impl ServerTls {
    /// The trust bundle and earliest unexpired anchor deadline in force now,
    /// to be read together before a handshake begins and handed to
    /// [`Self::vouching`] for the connection it makes.
    ///
    /// Reading both before `accept()` ensures that neither a bundle rotation
    /// nor a CA anchor expiring mid-handshake (e.g., during dual-CA rotation)
    /// can be masked by a newer snapshot taken after the handshake finishes.
    pub(crate) fn trust_snapshot(&self) -> TrustSnapshot {
        let now = self.source.clock().now();
        let identity = self.source.current();
        TrustSnapshot {
            digest: *identity.trust_bundle_digest(),
            next_anchor_expiry: identity.next_anchor_not_after(now),
        }
    }

    /// The chain the peer of `stream` proved, with the trust snapshot read
    /// before its handshake.
    pub(crate) fn vouching<IO>(
        &self,
        snapshot: TrustSnapshot,
        stream: &tokio_rustls::server::TlsStream<IO>,
    ) -> Vouching {
        let chain = stream
            .get_ref()
            .1
            .peer_certificates()
            .map(<[CertificateDer<'static>]>::to_vec)
            .unwrap_or_default();
        Vouching::new(chain, snapshot.digest, snapshot.next_anchor_expiry)
    }

    /// Whether the authentication a connection completed at its handshake
    /// still holds.
    ///
    /// The handshake judges both certificates once. An HTTP/2 connection can
    /// stay open for days, and the product's only revocation is a short
    /// certificate lifetime, so a request is served only while both
    /// certificate chains and their trust anchors are still inside their
    /// validity period (Architecture specification, "Identity and trust",
    /// identity rule 7: a node whose rotation lapses stops serving). Without
    /// this check an expired or revoked-by-expiry caller keeps its authority
    /// for as long as it keeps the connection open. The same holds for the
    /// trust bundle: a peer that was verified against an authority that has
    /// since left the bundle or expired is not served on the strength of that
    /// verification.
    pub(crate) fn lapse(&self, peer: &PeerIdentity, vouching: &Vouching) -> Option<Lapse> {
        let now = self.source.clock().now();
        let identity = self.source.current();
        if self.source.is_withdrawn() || now > identity.not_after() {
            return Some(Lapse::OwnCertificate);
        }
        if peer.is_expired_at(now) {
            return Some(Lapse::PeerCertificate);
        }
        if !vouching.holds(&identity, now) {
            return Some(Lapse::TrustBundle);
        }
        None
    }

    /// How long both certificate chains and trust anchors stay inside their
    /// validity period, judged by the identity source's clock; zero when the
    /// authentication of the connection has already lapsed for any reason in
    /// [`Lapse`].
    ///
    /// A replaced trust bundle is found when this is asked again, not at a
    /// time it predicts, so a caller asks at least every few seconds.
    pub(crate) fn authentication_left(&self, peer: &PeerIdentity, vouching: &Vouching) -> Duration {
        if self.lapse(peer, vouching).is_some() {
            return Duration::ZERO;
        }
        let now = self.source.clock().now();
        let mut ends = peer.not_after().min(self.source.current().not_after());
        if let Some(anchor_ends) = vouching.next_anchor_expiry() {
            ends = ends.min(anchor_ends);
        }
        // A certificate is valid up to and including its `notAfter`, so it
        // lapses one tick after it.
        ends.since(now).saturating_add(Duration::from_millis(1))
    }
}

impl fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTls")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// The HTTP version a server-side session negotiated.
pub(crate) fn server_protocol<IO>(stream: &tokio_rustls::server::TlsStream<IO>) -> Protocol {
    Protocol::negotiated(stream.get_ref().1.alpn_protocol())
}

/// Builds the server side of mutual TLS.
///
/// The configuration offers TLS 1.3 only, requires a client certificate,
/// validates its chain against the current trust bundle of `source` for
/// client authentication, and then applies the identity rules and `policy`.
/// It offers HTTP/2 and HTTP/1.1.
///
/// Sessions are never resumed. Every connection is a full handshake, so every
/// connection is checked against the trust bundle, the clock and the
/// certificates as they are at that moment; a resumed session would carry an
/// identity that was verified at some earlier time.
///
/// # Errors
/// Returns [`TlsConfigError`] when `policy` allows no trust domain or the TLS
/// library refuses the configuration.
pub fn server_config(
    source: Arc<IdentitySource>,
    policy: ServerTlsPolicy,
) -> Result<ServerTls, TlsConfigError> {
    if policy.allowed_trust_domains.is_empty() {
        return Err(TlsConfigError::NoAllowedTrustDomains);
    }
    let policy = Arc::new(policy);
    let provider = provider();
    let verifier = SpiffeClientVerifier {
        source: source.clone(),
        policy: policy.clone(),
        provider: provider.clone(),
    };
    let time = Arc::new(ClockTime(source.clock().clone()));
    let mut config = rustls::ServerConfig::builder_with_details(provider, time)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_cert_resolver(Arc::new(CurrentCertificate(source.clone())));
    config.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(ServerTls {
        config: Arc::new(config),
        policy,
        source,
    })
}

/// The client side of mutual TLS for one expected server, built by
/// [`client_config`].
#[derive(Clone)]
pub struct ClientTls {
    config: Arc<rustls::ClientConfig>,
    source: Arc<IdentitySource>,
}

impl ClientTls {
    /// Performs mutual TLS for a protocol with mandatory ALPN, such as direct
    /// PostgreSQL TLS. Authentication and identity rotation use the same
    /// verifier and resolver as the HTTP client. No application bytes are
    /// returned to the caller until the peer selects the exact protocol.
    ///
    /// # Errors
    /// Refuses an invalid protocol ID, a failed handshake, or missing or
    /// different ALPN.
    pub async fn connect_with_alpn<IO>(
        &self,
        io: IO,
        protocol: &[u8],
    ) -> Result<(tokio_rustls::client::TlsStream<IO>, PeerIdentity), HandshakeError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        if protocol.is_empty() || protocol.len() > 255 {
            return Err(HandshakeError::Tls(rustls::Error::NoApplicationProtocol));
        }
        let mut config = self.config.as_ref().clone();
        config.alpn_protocols = vec![protocol.to_vec()];
        let tls = Self {
            config: Arc::new(config),
            source: self.source.clone(),
        };
        let (stream, peer) = tls.connect(io).await?;
        if stream.get_ref().1.alpn_protocol() != Some(protocol) {
            return Err(HandshakeError::Tls(rustls::Error::NoApplicationProtocol));
        }
        Ok((stream, peer))
    }

    /// The configuration of the TLS library, for a caller that drives the
    /// handshake itself.
    #[must_use]
    pub fn rustls_config(&self) -> Arc<rustls::ClientConfig> {
        self.config.clone()
    }

    /// Performs the client side of a handshake on `io` and returns the
    /// encrypted stream with the identity the server proved.
    ///
    /// In TLS 1.3 the client finishes its part before the server has judged
    /// the client's certificate. A server that refuses this client therefore
    /// lets this function succeed and ends the connection with an alert on
    /// the first read.
    ///
    /// # Errors
    /// Returns [`HandshakeError`] when the handshake fails or the server is
    /// not the expected one. No application data has been written.
    pub async fn connect<IO>(
        &self,
        io: IO,
    ) -> Result<(tokio_rustls::client::TlsStream<IO>, PeerIdentity), HandshakeError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        if self.source.presentable().is_none() {
            return Err(HandshakeError::OwnIdentityExpired);
        }
        // The TLS library wants a name for the server. The verifier ignores
        // it and no name is sent (`enable_sni` is off), so every connection
        // uses the same placeholder.
        let placeholder = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::UNSPECIFIED).into());
        let stream = tokio_rustls::TlsConnector::from(self.config.clone())
            .connect(placeholder, io)
            .await
            .map_err(HandshakeError::classify)?;
        let peer = peer_of(stream.get_ref().1.peer_certificates())?;
        Ok((stream, peer))
    }
}

impl fmt::Debug for ClientTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTls").finish_non_exhaustive()
    }
}

/// The HTTP version a client-side session negotiated.
pub(crate) fn client_protocol<IO>(stream: &tokio_rustls::client::TlsStream<IO>) -> Protocol {
    Protocol::negotiated(stream.get_ref().1.alpn_protocol())
}

/// Builds the client side of mutual TLS for one expected server.
///
/// The configuration offers TLS 1.3 only, presents the current certificate of
/// `source`, validates the server's chain against the current trust bundle
/// for server authentication, ignores the server's DNS names and accepts the
/// server only when its SPIFFE ID is `expected`. It offers HTTP/2 and
/// HTTP/1.1, preferring HTTP/2.
///
/// Sessions are never resumed, for the reason given at [`server_config`] and
/// one more: every server is addressed by the same placeholder name, so a
/// session cache keyed by server name could offer one server's session to
/// another.
///
/// # Errors
/// Returns [`TlsConfigError`] when `expected` is an empty set or the TLS
/// library refuses the configuration.
pub fn client_config(
    source: Arc<IdentitySource>,
    expected: ExpectedServer,
) -> Result<ClientTls, TlsConfigError> {
    if expected.is_empty() {
        return Err(TlsConfigError::NoExpectedServer);
    }
    let provider = provider();
    let verifier = SpiffeServerVerifier {
        source: source.clone(),
        expected,
        provider: provider.clone(),
    };
    let time = Arc::new(ClockTime(source.clock().clone()));
    let mut config = rustls::ClientConfig::builder_with_details(provider, time)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_cert_resolver(Arc::new(CurrentCertificate(source.clone())));
    config.alpn_protocols = vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_sni = false;
    config.enable_early_data = false;
    Ok(ClientTls {
        config: Arc::new(config),
        source,
    })
}

#[cfg(test)]
mod tests {
    use tatarus_devpki::DevCa;

    use super::*;

    const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
    const HOUR: Duration = Duration::from_secs(3600);

    fn authority() -> DevCa {
        DevCa::generate(&TrustDomain::parse("dev.example").unwrap()).unwrap()
    }

    /// The identity of a workload signed by `ca` that trusts `bundle`.
    fn identity(ca: &DevCa, bundle: &str) -> WorkloadIdentity {
        let id = SpiffeId::parse("spiffe://dev.example/ns/test/sa/backend").unwrap();
        let own = ca.issue_workload(&id, None, HOUR, NOW).unwrap();
        WorkloadIdentity::from_pem(
            own.cert_chain_pem().as_bytes(),
            own.private_key_pem().as_bytes(),
            bundle.as_bytes(),
        )
        .unwrap()
    }

    /// The chain a client signed by `ca` proves.
    fn client_chain(ca: &DevCa) -> Vec<CertificateDer<'static>> {
        let id = SpiffeId::parse("spiffe://dev.example/ns/test/sa/agent").unwrap();
        let issued = ca.issue_workload(&id, None, HOUR, NOW).unwrap();
        vec![CertificateDer::from(issued.certificate_der().to_vec())]
    }

    fn vouched_by(ca: &DevCa) -> (Vouching, Sha256Digest) {
        let id = identity(ca, ca.bundle_pem());
        let digest = *id.trust_bundle_digest();
        let next_anchor = id.next_anchor_not_after(NOW);
        (Vouching::new(client_chain(ca), digest, next_anchor), digest)
    }

    #[test]
    fn a_bundle_that_gains_an_authority_still_vouches_for_the_peer_and_is_remembered() {
        let (first, second) = (authority(), authority());
        let (vouching, before) = vouched_by(&first);
        let both = format!("{}{}", first.bundle_pem(), second.bundle_pem());
        let grown = identity(&first, &both);
        assert_ne!(&before, grown.trust_bundle_digest());

        assert!(vouching.holds(&grown, NOW));
        let judged = vouching.state.lock().unwrap().judged_against;
        assert_eq!(&judged, grown.trust_bundle_digest());
    }

    #[test]
    fn a_bundle_that_loses_the_authority_withdraws_for_good() {
        let (first, second) = (authority(), authority());
        let (vouching, _) = vouched_by(&first);
        let replaced = identity(&second, second.bundle_pem());
        assert!(!vouching.holds(&replaced, NOW));
        // The authority coming back does not revive a connection that was
        // refused while it was gone.
        let restored = identity(&first, first.bundle_pem());
        assert!(!vouching.holds(&restored, NOW));
    }

    #[test]
    fn a_chain_that_cannot_be_judged_again_is_not_vouched_for() {
        let (first, second) = (authority(), authority());
        let grown = identity(
            &first,
            &format!("{}{}", first.bundle_pem(), second.bundle_pem()),
        );
        let id = identity(&first, first.bundle_pem());
        let digest = *id.trust_bundle_digest();
        let next_anchor = id.next_anchor_not_after(NOW);

        assert!(!Vouching::new(Vec::new(), digest, next_anchor).holds(&grown, NOW));
        // A moment before 1970 is no time to judge anything at.
        assert!(
            !Vouching::new(client_chain(&first), digest, next_anchor).holds(&grown, UnixMillis(-1))
        );
    }

    #[test]
    fn a_bundle_that_has_not_changed_is_not_judged_again() {
        let ca = authority();
        let unchanged = identity(&ca, ca.bundle_pem());
        // With no chain to judge, only the digest can answer while anchors are valid.
        let vouching = Vouching::new(
            Vec::new(),
            *unchanged.trust_bundle_digest(),
            unchanged.next_anchor_not_after(NOW),
        );
        assert!(vouching.holds(&unchanged, NOW));
    }

    #[test]
    fn an_anchor_expiring_before_the_leaf_triggers_reverification_without_a_bundle_change() {
        let ca = authority();
        let unchanged = identity(&ca, ca.bundle_pem());
        let anchor_end = unchanged.next_anchor_not_after(NOW).unwrap();
        // A chain whose leaf has not been judged yet for a timestamp after anchor expiry:
        // passing an empty chain proves `holds` actually re-runs chain verification once
        // `now > anchor_end` even though `trust_bundle_digest()` is unchanged (`N3`).
        let vouching = Vouching::new(
            Vec::new(),
            *unchanged.trust_bundle_digest(),
            Some(anchor_end),
        );
        assert!(vouching.holds(&unchanged, anchor_end));
        assert!(!vouching.holds(&unchanged, anchor_end.plus(Duration::from_millis(1))));
    }

    fn at(secs: u64) -> rcgen::CertificateParams {
        let mut params = rcgen::CertificateParams::default();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        params.not_before = epoch
            .checked_add(
                Duration::from_secs(u64::try_from(NOW.as_secs()).unwrap().saturating_sub(60))
                    .try_into()
                    .unwrap(),
            )
            .unwrap();
        params.not_after = epoch
            .checked_add(Duration::from_secs(secs).try_into().unwrap())
            .unwrap();
        params
    }

    /// An authority whose own certificate ends at `ca_not_after`, with a
    /// workload leaf that stays valid until `leaf_not_after`.
    fn short_lived_authority(
        ca_not_after: UnixMillis,
        leaf_not_after: UnixMillis,
    ) -> (String, String, String, Vec<CertificateDer<'static>>) {
        use rcgen::{
            BasicConstraints, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
            SanType,
        };

        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = at(u64::try_from(ca_not_after.as_secs()).unwrap());
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let bundle_pem = ca_cert.pem();

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = at(u64::try_from(leaf_not_after.as_secs()).unwrap());
        leaf_params.is_ca = IsCa::ExplicitNoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        leaf_params.subject_alt_names = vec![SanType::URI(
            "spiffe://dev.example/ns/test/sa/backend"
                .try_into()
                .unwrap(),
        )];
        let leaf = leaf_params
            .signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))
            .unwrap();
        let chain = vec![CertificateDer::from(leaf.der().to_vec())];
        (leaf.pem(), leaf_key.serialize_pem(), bundle_pem, chain)
    }

    #[test]
    fn an_expired_trust_anchor_stops_vouching_for_a_still_valid_leaf() {
        let ca_end = NOW.plus(Duration::from_secs(30 * 60));
        let leaf_end = NOW.plus(Duration::from_secs(2 * 60 * 60));
        let (chain_pem, key_pem, bundle_pem, chain) = short_lived_authority(ca_end, leaf_end);
        let id = WorkloadIdentity::from_pem(
            chain_pem.as_bytes(),
            key_pem.as_bytes(),
            bundle_pem.as_bytes(),
        )
        .unwrap();
        let vouching = Vouching::new(
            chain,
            *id.trust_bundle_digest(),
            id.next_anchor_not_after(NOW),
        );

        assert!(vouching.holds(&id, NOW));
        assert!(vouching.holds(&id, ca_end));
        // The leaf is still valid. webpki would still accept the chain under
        // the expired anchor; this check must not.
        let after_anchor = ca_end.plus(Duration::from_secs(1));
        assert!(after_anchor < leaf_end);
        assert!(!vouching.holds(&id, after_anchor));
        let (leaf, intermediates) = vouching.chain.split_first().unwrap();
        assert!(
            id.verify_client_chain(leaf, intermediates, unix_time(after_anchor).unwrap())
                .is_err()
        );
    }

    #[test]
    fn a_still_valid_anchor_keeps_vouching_after_a_sibling_anchor_expires() {
        let expired_end = NOW.plus(Duration::from_secs(30 * 60));
        let live_end = NOW.plus(Duration::from_secs(3 * 60 * 60));
        let leaf_end = NOW.plus(Duration::from_secs(2 * 60 * 60));
        let (_, _, expired_bundle, _) = short_lived_authority(expired_end, leaf_end);
        let (chain_pem, key_pem, live_bundle, chain) = short_lived_authority(live_end, leaf_end);
        let bundle = format!("{expired_bundle}{live_bundle}");
        let id =
            WorkloadIdentity::from_pem(chain_pem.as_bytes(), key_pem.as_bytes(), bundle.as_bytes())
                .unwrap();
        let vouching = Vouching::new(
            chain,
            *id.trust_bundle_digest(),
            id.next_anchor_not_after(NOW),
        );
        let after_expired = expired_end.plus(Duration::from_secs(1));
        assert!(vouching.holds(&id, after_expired));
    }

    #[test]
    fn all_expired_anchors_still_trigger_reverification_and_withdraw_vouching() {
        let ca = authority();
        let unchanged = identity(&ca, ca.bundle_pem());
        let anchor_end = unchanged.next_anchor_not_after(NOW).unwrap();
        let past_all_anchors = anchor_end.plus(Duration::from_secs(60));
        assert_eq!(
            unchanged.next_anchor_not_after(past_all_anchors),
            Some(anchor_end)
        );
        let vouching = Vouching::new(
            Vec::new(),
            *unchanged.trust_bundle_digest(),
            unchanged.next_anchor_not_after(past_all_anchors),
        );
        assert!(!vouching.holds(&unchanged, past_all_anchors));
    }
}
