//! Mutual TLS 1.3 configurations in which a peer is known by the SPIFFE ID in
//! its certificate and by nothing else.
//!
//! Both configurations read the current [`WorkloadIdentity`] from an
//! [`IdentitySource`] at every handshake: the certificate this side presents
//! and the trust bundle the other side is verified against. Rotating either
//! therefore needs no new configuration and no restart.
//!
//! Both also consult the certificate deny list the source holds,
//! [`RevokedSerials`]: a peer whose verified chain is listed is refused, at
//! the handshake and, on the server side, on a connection already open.
//!
//! [`WorkloadIdentity`]: crate::identity::WorkloadIdentity

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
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

/// The refusal of a peer whose certificate is on the deny list.
///
/// It is the same whatever entry matched and wherever the check ran: a
/// handshake fails with [`HandshakeError::Certificate`] carrying this error
/// (and, when the verifier found the entry during the handshake, the peer is
/// sent the `certificate_revoked` alert), and an open connection lapses as
/// it would at its peer's `notAfter`.
const REVOKED: rustls::Error = rustls::Error::InvalidCertificate(CertificateError::Revoked);

/// One certificate on a [`RevokedSerials`] deny list: the issuer that signed
/// it and the serial number that issuer gave it, the pair RFC 5280 says
/// identifies a certificate (section 4.1.2.2) and the pair a CRL entry
/// names.
///
/// The issuer is held as the SHA-256 digest of the DER encoding of its
/// distinguished name, the certificate's `issuer` field exactly as it appears
/// there, tag and length included. A CRL's own `issuer` field is the same
/// bytes for the certificates it covers, so an embedder that reads a CRL can
/// hash that field as it stands. The serial number is compared without its
/// leading zero bytes: the DER content of the `serialNumber` integer and the
/// bare magnitude that tools print for a positive serial number name the same
/// certificate. (The cost is that a non-conforming negative serial number
/// matches the positive one with the same digits, under the same issuer;
/// that refuses more, never less.)
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RevokedSerial {
    issuer: Sha256Digest,
    serial: Box<[u8]>,
}

/// Why a [`RevokedSerial`] could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RevokedSerialError {
    /// The issuer name is not exactly one DER `SEQUENCE`.
    #[error("the issuer name is not one DER-encoded distinguished name")]
    IssuerName,
    /// The certificate is not a DER X.509 certificate this crate can read.
    #[error("the certificate is not a readable DER X.509 certificate")]
    Certificate,
}

impl RevokedSerial {
    /// The entry for the certificate with `serial`, issued by the authority
    /// whose distinguished name has the SHA-256 digest `issuer_name_digest`.
    ///
    /// `serial` is the big-endian serial number, as the DER content of the
    /// `serialNumber` integer or as its magnitude; leading zero bytes are
    /// ignored.
    #[must_use]
    pub fn new(issuer_name_digest: Sha256Digest, serial: &[u8]) -> Self {
        let start = serial
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(serial.len());
        Self {
            issuer: issuer_name_digest,
            serial: serial.get(start..).unwrap_or_default().into(),
        }
    }

    /// The entry for the certificate with `serial`, issued by the authority
    /// whose distinguished name is `issuer_name_der`: the DER encoding of
    /// the name, tag and length included, as a certificate's or a CRL's
    /// `issuer` field holds it.
    ///
    /// # Errors
    /// Returns [`RevokedSerialError::IssuerName`] when `issuer_name_der` is
    /// not exactly one DER `SEQUENCE` of under 64 KiB. Only the outer
    /// encoding is checked; a name that is well framed and wrong matches
    /// nothing.
    pub fn for_issuer_name(
        issuer_name_der: &[u8],
        serial: &[u8],
    ) -> Result<Self, RevokedSerialError> {
        match crate::x509::take_der_sequence(issuer_name_der) {
            Ok((_, [])) => Ok(Self::new(tatarus_crypto::sha256(issuer_name_der), serial)),
            _ => Err(RevokedSerialError::IssuerName),
        }
    }

    /// The entry that names `certificate`: its issuer and its serial number,
    /// as the TLS library's own certificate reader sees them.
    ///
    /// # Errors
    /// Returns [`RevokedSerialError::Certificate`] when `certificate` cannot
    /// be read.
    pub fn of_certificate(certificate: &CertificateDer<'_>) -> Result<Self, RevokedSerialError> {
        Self::read(certificate).ok_or(RevokedSerialError::Certificate)
    }

    /// The entry of a certificate, or `None` when it cannot be read.
    fn read(certificate: &CertificateDer<'_>) -> Option<Self> {
        let parsed = webpki::EndEntityCert::try_from(certificate).ok()?;
        Some(Self::new(
            sequence_digest(parsed.issuer())?,
            parsed.serial(),
        ))
    }

    /// The SHA-256 digest of the issuer's DER-encoded distinguished name.
    #[must_use]
    pub fn issuer_name_digest(&self) -> &Sha256Digest {
        &self.issuer
    }

    /// The serial number, big-endian, without leading zero bytes. Empty for
    /// a serial number of zero.
    #[must_use]
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }
}

/// The SHA-256 digest of the DER `SEQUENCE` whose content is `content`.
///
/// The certificate reader gives the content of the issuer name without its
/// tag and length. DER has one encoding of a length, the shortest, so putting
/// them back gives the bytes the certificate holds. `None` only for a length
/// that no certificate could carry.
fn sequence_digest(content: &[u8]) -> Option<Sha256Digest> {
    let mut digest = tatarus_crypto::Sha256::new();
    digest.update(&[0x30]);
    match u8::try_from(content.len()) {
        Ok(short) if short < 0x80 => digest.update(&[short]),
        _ => {
            let length = content.len().to_be_bytes();
            let first = length.iter().position(|byte| *byte != 0)?;
            let significant = length.get(first..)?;
            digest.update(&[0x80 | u8::try_from(significant.len()).ok()?]);
            digest.update(significant);
        }
    }
    digest.update(content);
    Some(digest.finish())
}

impl fmt::Debug for RevokedSerial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let serial: String = self
            .serial
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        f.debug_struct("RevokedSerial")
            .field("issuer_name_digest", &self.issuer)
            .field("serial", &serial)
            .finish()
    }
}

/// A deny list of certificates, held in memory and replaced as a whole by
/// the embedder, which is the one that knows a workload was killed.
///
/// There is no CRL or OCSP fetching here (known limit N5): an embedder that
/// learns of a revocation, from the Revocation service, a CRL it reads or an
/// operator, calls [`RevokedSerials::replace`] with the complete list. The
/// list is shared by every handle cloned from it, and each
/// [`IdentitySource`] holds one, which [`IdentitySource::revoked_serials`]
/// hands out.
///
/// Every TLS configuration built from that source consults the list:
///
/// - during each handshake, after the peer's chain has verified against the
///   trust bundle and before any name in its certificate is read, so a
///   listed certificate is never an identity;
/// - once more on the verified chain when the handshake returns, before the
///   [`PeerIdentity`] is handed on;
/// - and on every request and every credential check of a connection a
///   server already holds, so a replacement takes effect on open connections
///   within the server's credential check interval as well as on new ones.
///   A connection refused this way stays refused if the entry is later
///   removed. A client's pooled connections are judged at their handshake
///   only.
///
/// So do the two checks of a chain that arrives forwarded instead of in a
/// handshake, at the same point, after the chain verifies and before its
/// names are read: [`IdentitySource::verify_forwarded_peer`], and
/// [`WorkloadIdentity::verify_forwarded_svid`] on a generation the source
/// installed, which shares the source's list.
///
/// [`WorkloadIdentity::verify_forwarded_svid`]: crate::identity::WorkloadIdentity::verify_forwarded_svid
///
/// The leaf is matched, and so is every intermediate the peer sent that can
/// be read; an intermediate that cannot be read cannot have been on the path
/// that verified, because the chain verifier skips it too. A listed
/// certificate is refused with one fixed error whichever entry matched: see
/// [`HandshakeError::Certificate`] and `CertificateError::Revoked`. An empty
/// list refuses nothing, and the handshake checks then do not read the
/// certificates at all.
#[derive(Clone, Default)]
pub struct RevokedSerials {
    listed: Arc<RwLock<BTreeSet<RevokedSerial>>>,
}

impl RevokedSerials {
    /// An empty list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the whole list with `entries`.
    ///
    /// The new list is built first and installed in one step, so a handshake
    /// sees the old list or the new one and never a mixture. Handshakes that
    /// begin afterwards, and requests on open connections, are judged against
    /// the new list.
    pub fn replace<I>(&self, entries: I)
    where
        I: IntoIterator<Item = RevokedSerial>,
    {
        let fresh: BTreeSet<RevokedSerial> = entries.into_iter().collect();
        let count = fresh.len();
        *self.listed.write().unwrap_or_else(PoisonError::into_inner) = fresh;
        tracing::info!(entries = count, "certificate deny list replaced");
    }

    /// How many certificates are listed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.listed
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether no certificate is listed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.listed
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Whether `entry` is listed.
    #[must_use]
    pub fn contains(&self, entry: &RevokedSerial) -> bool {
        self.listed
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(entry)
    }

    /// Refuses a chain whose leaf, or any intermediate the peer sent, is
    /// listed. Runs on a chain that has already verified.
    pub(crate) fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), rustls::Error> {
        if self.is_empty() {
            return Ok(());
        }
        if self.lists_any(chain_entries(end_entity, intermediates).as_deref()) {
            Err(REVOKED)
        } else {
            Ok(())
        }
    }

    /// Whether any of `entries` is listed. `None`, a chain whose leaf could
    /// not be read, is refused unless the list is empty.
    fn lists_any(&self, entries: Option<&[RevokedSerial]>) -> bool {
        let listed = self.listed.read().unwrap_or_else(PoisonError::into_inner);
        if listed.is_empty() {
            return false;
        }
        entries.is_none_or(|entries| entries.iter().any(|entry| listed.contains(entry)))
    }
}

impl fmt::Debug for RevokedSerials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokedSerials")
            .field("entries", &self.len())
            .finish()
    }
}

/// The deny-list entries a chain could match: the leaf's, then those of the
/// intermediates that can be read. `None` when the leaf cannot be read.
fn chain_entries(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Option<Vec<RevokedSerial>> {
    let mut entries = Vec::with_capacity(intermediates.len().saturating_add(1));
    entries.push(RevokedSerial::read(end_entity)?);
    entries.extend(intermediates.iter().filter_map(RevokedSerial::read));
    Some(entries)
}

/// The deny-list check after a handshake, on the chain the peer proved.
fn check_revoked(
    source: &IdentitySource,
    certificates: Option<&[CertificateDer<'_>]>,
) -> Result<(), HandshakeError> {
    let (leaf, intermediates) = certificates
        .and_then(<[CertificateDer<'_>]>::split_first)
        .ok_or(HandshakeError::Identity(PeerIdentityError::NoCertificate))?;
    source
        .revoked_serials()
        .check(leaf, intermediates)
        .map_err(HandshakeError::Certificate)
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
pub(crate) fn unix_time(now: UnixMillis) -> Option<UnixTime> {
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
        identity
            .client_chain_verifier()
            .verify_client_cert(end_entity, intermediates, now)?;
        // A chain that verified and is on the deny list is refused before
        // anything in it is taken for an identity.
        self.source
            .revoked_serials()
            .check(end_entity, intermediates)?;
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
        // Signatures, validity period, path constraints and the
        // server-authentication key usage, against the current trust bundle.
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &certificate,
            identity.roots(),
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        // A verified chain on the deny list is refused before its names are
        // read, as on the server side.
        self.source
            .revoked_serials()
            .check(end_entity, intermediates)?;
        // The server name is deliberately not compared with the
        // certificate's DNS names: a name is not an identity. The SPIFFE ID
        // is, and it is pinned here.
        let peer = PeerIdentity::from_validated_leaf(end_entity).map_err(refusal)?;
        if !self.expected.matches(peer.spiffe_id()) {
            return Err(refusal(PeerIdentityError::UnexpectedServer));
        }
        // Enforce per-TrustDomain CA isolation on server certificates too (`TG-AUD-007`).
        let domain_roots = identity
            .roots_for_domain(peer.spiffe_id().trust_domain())
            .ok_or(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &certificate,
            domain_roots,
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
/// The certificate here is the one the verifier accepted during the
/// handshake, so reading its names again cannot fail; if it does, the
/// connection is refused all the same.
fn peer_of(certificates: Option<&[CertificateDer<'_>]>) -> Result<PeerIdentity, HandshakeError> {
    let leaf = certificates
        .and_then(<[CertificateDer<'_>]>::first)
        .ok_or(HandshakeError::Identity(PeerIdentityError::NoCertificate))?;
    PeerIdentity::from_validated_leaf(leaf).map_err(HandshakeError::Identity)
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
        let certificates = stream.get_ref().1.peer_certificates();
        let peer = peer_of(certificates)?;
        // The verifier applied the policy and the deny list during the
        // handshake. Both are cheap, so they are applied again to the value
        // that is handed on, which also catches a list replaced while the
        // handshake ran.
        self.policy.check(&peer).map_err(HandshakeError::Identity)?;
        check_revoked(&self.source, certificates)?;
        Ok((stream, peer))
    }
}

/// Why a request on a connection that was authenticated earlier is no longer
/// served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lapse {
    /// This listener's own certificate has expired.
    OwnCertificate,
    /// The certificate the peer proved at the handshake has expired, or it
    /// or an intermediate the peer sent with it is now on the deny list
    /// ([`RevokedSerials`]).
    PeerCertificate,
    /// The trust bundle was replaced by one that no longer vouches for the
    /// chain the peer proved.
    TrustBundle,
}

/// What vouches for the peer of one connection: the chain it proved at the
/// handshake, and the trust bundle that chain was last judged against.
///
/// A replaced trust bundle is not a reason by itself to stop serving a peer.
/// Rotating authorities starts by adding the next one, and every peer is
/// still vouched for by the authority that signed it. So when the bundle
/// differs from the one the chain was judged against, the chain is judged
/// again against the new bundle: if it still verifies, the connection carries
/// on under the new bundle; if it does not, the authority that vouched for
/// the peer is gone, and the connection lapses for good. A lapse is never
/// undone, so a bundle that comes back does not revive a connection that was
/// already refused.
///
/// The deny list is applied the same way: the chain's entries are read once,
/// when the connection is made, and looked up in the list as it stands at
/// each check. A connection whose chain is found listed is revoked for good,
/// and removing the entry later does not revive it.
pub(crate) struct Vouching {
    /// The leaf first, then the intermediates, as the peer sent them.
    chain: Vec<CertificateDer<'static>>,
    /// The deny-list entries of the chain; `None` when the leaf could not be
    /// read, which any non-empty list refuses.
    entries: Option<Vec<RevokedSerial>>,
    judged_against: Mutex<Sha256Digest>,
    withdrawn: AtomicBool,
    revoked: AtomicBool,
}

impl Vouching {
    /// `judged_against` is the bundle digest read before the handshake began;
    /// see [`ServerTls::trust_bundle_digest`].
    pub(crate) fn new(chain: Vec<CertificateDer<'static>>, judged_against: Sha256Digest) -> Self {
        let entries = chain
            .split_first()
            .and_then(|(leaf, intermediates)| chain_entries(leaf, intermediates));
        Self {
            chain,
            entries,
            judged_against: Mutex::new(judged_against),
            withdrawn: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        }
    }

    /// Whether the chain is on `list` now, or was at an earlier check.
    fn is_revoked(&self, list: &RevokedSerials) -> bool {
        if self.revoked.load(Ordering::Acquire) {
            return true;
        }
        let listed = list.lists_any(self.entries.as_deref());
        if listed {
            self.revoked.store(true, Ordering::Release);
        }
        listed
    }

    /// Whether the bundle of `identity` still vouches for the chain, judging
    /// the chain again if the bundle is not the one it was last judged
    /// against. `now` is the time the chain is judged at.
    fn holds(&self, identity: &WorkloadIdentity, now: UnixMillis) -> bool {
        if self.withdrawn.load(Ordering::Acquire) {
            return false;
        }
        let current = *identity.trust_bundle_digest();
        // The lock is held through the check so that two callers do not both
        // judge the same chain; the check is a few signatures.
        let mut judged = self
            .judged_against
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *judged == current {
            return true;
        }
        let verifies = match (self.chain.split_first(), unix_time(now)) {
            (Some((leaf, intermediates)), Some(time)) => {
                identity
                    .client_chain_verifier()
                    .verify_client_cert(leaf, intermediates, time)
                    .is_ok()
                    && PeerIdentity::from_validated_leaf(leaf).is_ok_and(|peer| {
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
            *judged = current;
        } else {
            self.withdrawn.store(true, Ordering::Release);
        }
        verifies
    }
}

impl ServerTls {
    /// The trust bundle in force now, to be read before a handshake begins
    /// and handed to [`Vouching::new`] for the connection it makes.
    ///
    /// Read before and not after: if the bundle is replaced while the
    /// handshake runs, the connection then looks older than it may be, and
    /// is judged again at its first check, never late.
    pub(crate) fn trust_bundle_digest(&self) -> Sha256Digest {
        *self.source.current().trust_bundle_digest()
    }

    /// The chain the peer of `stream` proved, with the bundle digest read
    /// before its handshake.
    pub(crate) fn vouching<IO>(
        &self,
        judged_against: Sha256Digest,
        stream: &tokio_rustls::server::TlsStream<IO>,
    ) -> Vouching {
        let chain = stream
            .get_ref()
            .1
            .peer_certificates()
            .map(<[CertificateDer<'static>]>::to_vec)
            .unwrap_or_default();
        Vouching::new(chain, judged_against)
    }

    /// Whether the authentication a connection completed at its handshake
    /// still holds.
    ///
    /// The handshake judges both certificates once. An HTTP/2 connection can
    /// stay open for days, and the product's main revocation is a short
    /// certificate lifetime, so a request is served only while both
    /// certificates are still inside their validity period (Architecture
    /// specification, "Identity and trust", identity rule 7: a node whose
    /// rotation lapses stops serving). Without this check an expired or
    /// revoked-by-expiry caller keeps its authority for as long as it keeps
    /// the connection open. The same holds for the trust bundle: a peer that
    /// was verified against an authority that has since left the bundle is
    /// not served on the strength of that verification. And it holds for the
    /// deny list: a peer whose certificate the embedder has since listed in
    /// [`RevokedSerials`] is not served either.
    pub(crate) fn lapse(&self, peer: &PeerIdentity, vouching: &Vouching) -> Option<Lapse> {
        let now = self.source.clock().now();
        let identity = self.source.current();
        if self.source.is_withdrawn() || now > identity.not_after() {
            return Some(Lapse::OwnCertificate);
        }
        if peer.is_expired_at(now) || vouching.is_revoked(self.source.revoked_serials()) {
            return Some(Lapse::PeerCertificate);
        }
        if !vouching.holds(&identity, now) {
            return Some(Lapse::TrustBundle);
        }
        None
    }

    /// How long both certificates stay inside their validity period, judged
    /// by the identity source's clock; zero when the authentication of the
    /// connection has already lapsed for any reason in [`Lapse`].
    ///
    /// A replaced trust bundle or deny list is found when this is asked
    /// again, not at a time it predicts, so a caller asks at least every few
    /// seconds.
    pub(crate) fn authentication_left(&self, peer: &PeerIdentity, vouching: &Vouching) -> Duration {
        if self.lapse(peer, vouching).is_some() {
            return Duration::ZERO;
        }
        let now = self.source.clock().now();
        let ends = peer.not_after().min(self.source.current().not_after());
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
        let certificates = stream.get_ref().1.peer_certificates();
        let peer = peer_of(certificates)?;
        check_revoked(&self.source, certificates)?;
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
        let digest = *identity(ca, ca.bundle_pem()).trust_bundle_digest();
        (Vouching::new(client_chain(ca), digest), digest)
    }

    #[test]
    fn a_bundle_that_gains_an_authority_still_vouches_for_the_peer_and_is_remembered() {
        let (first, second) = (authority(), authority());
        let (vouching, before) = vouched_by(&first);
        let both = format!("{}{}", first.bundle_pem(), second.bundle_pem());
        let grown = identity(&first, &both);
        assert_ne!(&before, grown.trust_bundle_digest());

        assert!(vouching.holds(&grown, NOW));
        let judged = *vouching.judged_against.lock().unwrap();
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
        let digest = *identity(&first, first.bundle_pem()).trust_bundle_digest();

        assert!(!Vouching::new(Vec::new(), digest).holds(&grown, NOW));
        // A moment before 1970 is no time to judge anything at.
        assert!(!Vouching::new(client_chain(&first), digest).holds(&grown, UnixMillis(-1)));
    }

    #[test]
    fn a_bundle_that_has_not_changed_is_not_judged_again() {
        let ca = authority();
        let unchanged = identity(&ca, ca.bundle_pem());
        // With no chain to judge, only the digest can answer.
        let vouching = Vouching::new(Vec::new(), *unchanged.trust_bundle_digest());
        assert!(vouching.holds(&unchanged, NOW));
    }

    // ---- The certificate deny list ---------------------------------------

    /// The certificate of the authority itself, which a peer may send along
    /// as if it were an intermediate.
    fn authority_certificate(ca: &DevCa) -> CertificateDer<'static> {
        use rustls::pki_types::pem::PemObject;
        CertificateDer::from_pem_slice(ca.bundle_pem().as_bytes()).unwrap()
    }

    fn is_revoked(result: &Result<(), rustls::Error>) -> bool {
        matches!(
            result,
            Err(rustls::Error::InvalidCertificate(CertificateError::Revoked))
        )
    }

    /// The entry read from a certificate is its issuer's encoded name and its
    /// serial number as a second, independent reader sees them.
    #[test]
    fn an_entry_names_the_issuer_and_serial_another_reader_sees() {
        let ca = authority();
        for certificate in [client_chain(&ca).remove(0), authority_certificate(&ca)] {
            let (_, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref()).unwrap();
            let entry = RevokedSerial::of_certificate(&certificate).unwrap();
            let expected =
                RevokedSerial::for_issuer_name(parsed.issuer().as_raw(), parsed.raw_serial())
                    .unwrap();
            assert_eq!(entry, expected);
            assert_eq!(
                entry.issuer_name_digest(),
                &tatarus_crypto::sha256(parsed.issuer().as_raw())
            );
            assert_eq!(
                entry.serial(),
                parsed
                    .raw_serial()
                    .strip_prefix(&[0])
                    .unwrap_or(parsed.raw_serial())
            );
        }
        assert_eq!(
            RevokedSerial::of_certificate(&CertificateDer::from(b"not a certificate".to_vec())),
            Err(RevokedSerialError::Certificate)
        );
    }

    /// The DER content of a serial number and its bare magnitude are the same
    /// serial number; an issuer name is one whole DER `SEQUENCE` or nothing.
    #[test]
    fn leading_zero_bytes_are_ignored_and_an_issuer_name_must_be_one_sequence() {
        let issuer = tatarus_crypto::sha256(b"issuer");
        assert_eq!(
            RevokedSerial::new(issuer, &[0x00, 0x80, 0x01]),
            RevokedSerial::new(issuer, &[0x80, 0x01])
        );
        assert_eq!(
            RevokedSerial::new(issuer, &[0x00, 0x00]).serial(),
            &[] as &[u8]
        );
        assert_ne!(
            RevokedSerial::new(issuer, &[0x01]),
            RevokedSerial::new(tatarus_crypto::sha256(b"other"), &[0x01])
        );
        // An empty name is `30 00`; the content alone, a truncated encoding
        // and trailing bytes are refused.
        assert!(RevokedSerial::for_issuer_name(&[0x30, 0x00], &[1]).is_ok());
        for bad in [
            &[][..],
            &[0x31, 0x00],
            &[0x30, 0x02, 0x05],
            &[0x30, 0x00, 0x00],
        ] {
            assert_eq!(
                RevokedSerial::for_issuer_name(bad, &[1]),
                Err(RevokedSerialError::IssuerName),
                "{bad:02x?}"
            );
        }
    }

    /// The tag and length put back in front of an issuer name's content are
    /// the DER encoding, in the short form and in the long forms alike.
    #[test]
    fn a_name_is_hashed_with_its_der_tag_and_length() {
        for length in [0_usize, 1, 127, 128, 255, 256, 65_535, 65_536] {
            let content = vec![0x31_u8; length];
            let mut encoded = vec![0x30_u8];
            if length < 0x80 {
                encoded.push(u8::try_from(length).unwrap());
            } else {
                let bytes = length.to_be_bytes();
                let first = bytes.iter().position(|byte| *byte != 0).unwrap();
                encoded.push(0x80 | u8::try_from(bytes.len() - first).unwrap());
                encoded.extend_from_slice(&bytes[first..]);
            }
            encoded.extend_from_slice(&content);
            assert_eq!(
                sequence_digest(&content),
                Some(tatarus_crypto::sha256(&encoded)),
                "{length}"
            );
            // A name given by the embedder is read with this crate's DER
            // reader, which takes lengths under 64 KiB, as a certificate's.
            let given = RevokedSerial::for_issuer_name(&encoded, &[1]);
            if length < 65_536 {
                assert_eq!(
                    given.unwrap().issuer_name_digest(),
                    &tatarus_crypto::sha256(&encoded),
                    "{length}"
                );
            } else {
                assert_eq!(given, Err(RevokedSerialError::IssuerName), "{length}");
            }
        }
    }

    /// An empty list refuses nothing and reads nothing, not even a
    /// certificate that cannot be read.
    #[test]
    fn an_empty_list_changes_nothing() {
        let list = RevokedSerials::new();
        assert!(list.is_empty());
        let garbage = CertificateDer::from(b"not a certificate".to_vec());
        assert!(list.check(&garbage, &[]).is_ok());
        let ca = authority();
        let chain = client_chain(&ca);
        assert!(list.check(&chain[0], &[]).is_ok());
        list.replace([]);
        assert!(list.check(&chain[0], &[authority_certificate(&ca)]).is_ok());
    }

    /// A listed leaf is refused with the one fixed reason; a certificate with
    /// another serial, or the same serial from another issuer, is not.
    #[test]
    fn a_listed_leaf_is_refused_and_an_unlisted_one_is_not() {
        let ca = authority();
        let listed = client_chain(&ca).remove(0);
        let unlisted = client_chain(&ca).remove(0);
        let entry = RevokedSerial::of_certificate(&listed).unwrap();
        let list = RevokedSerials::new();
        list.replace([entry.clone()]);
        assert_eq!(list.len(), 1);
        assert!(list.contains(&entry));

        assert!(is_revoked(&list.check(&listed, &[])));
        assert!(list.check(&unlisted, &[]).is_ok());

        // The same serial number under another issuer is another certificate.
        let elsewhere =
            RevokedSerial::new(tatarus_crypto::sha256(b"another issuer"), entry.serial());
        list.replace([elsewhere]);
        assert!(list.check(&listed, &[]).is_ok());
    }

    /// An intermediate the peer sent is matched as the leaf is; one that
    /// cannot be read is passed over, because no chain verifier could have
    /// used it; a leaf that cannot be read is refused by a list that is not
    /// empty.
    #[test]
    fn an_intermediate_is_matched_and_an_unreadable_leaf_is_refused() {
        let ca = authority();
        let leaf = client_chain(&ca).remove(0);
        let intermediate = authority_certificate(&ca);
        let garbage = CertificateDer::from(b"not a certificate".to_vec());
        let list = RevokedSerials::new();
        list.replace([RevokedSerial::of_certificate(&intermediate).unwrap()]);

        assert!(list.check(&leaf, &[]).is_ok());
        assert!(is_revoked(
            &list.check(&leaf, std::slice::from_ref(&intermediate))
        ));
        assert!(is_revoked(
            &list.check(&leaf, &[garbage.clone(), intermediate])
        ));
        assert!(list.check(&leaf, std::slice::from_ref(&garbage)).is_ok());
        assert!(is_revoked(&list.check(&garbage, &[])));
    }

    /// Replacing the list takes effect at the next check, both ways, and a
    /// clone of the handle shares the list.
    #[test]
    fn a_replaced_list_takes_effect_at_the_next_check() {
        let ca = authority();
        let leaf = client_chain(&ca).remove(0);
        let list = RevokedSerials::new();
        let embedder = list.clone();
        assert!(list.check(&leaf, &[]).is_ok());
        embedder.replace([RevokedSerial::of_certificate(&leaf).unwrap()]);
        assert!(is_revoked(&list.check(&leaf, &[])));
        embedder.replace([]);
        assert!(list.check(&leaf, &[]).is_ok());
    }

    /// An open connection whose chain is listed is revoked for good: removing
    /// the entry later does not revive it. With an empty list, even a
    /// connection whose chain could not be read is not revoked.
    #[test]
    fn an_open_connection_found_listed_stays_revoked() {
        let ca = authority();
        let (vouching, _) = vouched_by(&ca);
        let list = RevokedSerials::new();
        assert!(!vouching.is_revoked(&list));
        list.replace([RevokedSerial::of_certificate(&vouching.chain[0]).unwrap()]);
        assert!(vouching.is_revoked(&list));
        list.replace([]);
        assert!(vouching.is_revoked(&list));

        let digest = *identity(&ca, ca.bundle_pem()).trust_bundle_digest();
        let unreadable = Vouching::new(vec![CertificateDer::from(b"junk".to_vec())], digest);
        assert!(!unreadable.is_revoked(&list));
        list.replace([RevokedSerial::new(tatarus_crypto::sha256(b"x"), &[1])]);
        assert!(unreadable.is_revoked(&list));
    }
}
