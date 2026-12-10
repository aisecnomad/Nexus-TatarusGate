//! Verify a client certificate chain that arrives forwarded, outside a TLS
//! handshake, with the checks the handshake applies.
//!
//! Two callers hold a chain they did not receive in a handshake of their own:
//!
//! - a proxy-fronted service, such as the gateway, reads the client chain
//!   its proxy terminated and forwards. [`IdentitySource::verify_forwarded_peer`]
//!   turns it into a [`PeerIdentity`] of the local trust domain;
//! - the Token Service reads the chain an exchange carries.
//!   [`WorkloadIdentity::verify_forwarded_svid`] checks it against the actor
//!   and pod the exchange names and gives the key its proof is signed with.
//!
//! Both run one core, in this order: bounds on the number and the total size
//! of the certificates; the chain against the anchors of this workload's own
//! trust domain, and against no other anchor in the bundle, at the time
//! given (a federated authority cannot vouch for a local actor:
//! `TG-AUD-007`, `CC-SWARM-003`); the certificate deny list
//! ([`IdentitySource::revoked_serials`], known limit N5), on the chain that
//! verified and before any name in it is read; the names, by the extraction
//! rules of [`PeerIdentity`]; the end of the leaf's validity to the
//! millisecond; and the SPIFFE ID's trust domain, which must be this
//! workload's own.
//!
//! What a forwarded chain proves is less than a handshake proves. The chain
//! is verified here, so its names are as trustworthy as a handshake's. Its
//! private key was not used here: whoever forwarded the chain is trusted to
//! have seen the key used (the proxy's own handshake with the client), or
//! the caller checks a signature itself (the exchange proof). Possession is
//! the forwarder's statement, never this crate's.

use rustls::CertificateError;
use rustls::pki_types::CertificateDer;
use tatarus_core::{PodUid, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::sig::PublicKey;

use crate::identity::{
    IdentitySource, MAX_CHAIN_CERTIFICATES, MAX_IDENTITY_FILE_BYTES, WorkloadIdentity,
};
use crate::peer::{PeerIdentity, PeerIdentityError};
use crate::tls::{RevokedSerials, unix_time};

/// The subject key and certificate bounds after chain and workload checks.
pub struct ForwardedSvid {
    key: PublicKey,
    thumbprint: Sha256Digest,
    not_before: UnixMillis,
    not_after: UnixMillis,
}

impl ForwardedSvid {
    /// The public key to use for the agent's request signature.
    #[must_use]
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// RFC 8705 digest of the same leaf.
    #[must_use]
    pub fn thumbprint(&self) -> &Sha256Digest {
        &self.thumbprint
    }

    /// First instant of certificate validity.
    #[must_use]
    pub fn not_before(&self) -> UnixMillis {
        self.not_before
    }

    /// Last instant of certificate validity.
    #[must_use]
    pub fn not_after(&self) -> UnixMillis {
        self.not_after
    }
}

/// The chain, workload or public key is unsuitable for this exchange.
#[derive(Debug, thiserror::Error)]
#[error("the forwarded SVID was refused")]
pub struct ForwardedSvidError;

/// Why a forwarded certificate chain names no peer.
///
/// Every variant is a refusal. The variants say which check refused, for the
/// log of the service that holds the chain; a reply to the client should not
/// tell it which.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ForwardedPeerError {
    /// The chain is empty.
    #[error("no certificate was forwarded")]
    NoCertificate,
    /// The chain has more than [`MAX_CHAIN_CERTIFICATES`] certificates.
    #[error("the forwarded chain has more than {MAX_CHAIN_CERTIFICATES} certificates")]
    TooManyCertificates,
    /// The certificates add up to more than [`MAX_IDENTITY_FILE_BYTES`].
    #[error("the forwarded chain is larger than {MAX_IDENTITY_FILE_BYTES} bytes")]
    TooLarge,
    /// The chain does not verify against the anchors of this workload's own
    /// trust domain: an unknown or federated issuer, a bad signature, a
    /// certificate that cannot be read, or a key usage that is not client
    /// authentication.
    #[error("the forwarded chain does not verify against the local trust domain's anchors")]
    Untrusted,
    /// A certificate of the chain has expired.
    #[error("a forwarded certificate has expired")]
    Expired,
    /// A certificate of the chain is not valid yet.
    #[error("a forwarded certificate is not valid yet")]
    NotYetValid,
    /// The leaf or an intermediate is on the certificate deny list.
    #[error("a forwarded certificate is on the deny list")]
    Revoked,
    /// The leaf's names break the extraction rules of [`PeerIdentity`], name
    /// another trust domain ([`PeerIdentityError::TrustDomainNotAllowed`]),
    /// or carry no pod instance where one is required
    /// ([`PeerIdentityError::PodUidRequired`]).
    #[error("the forwarded leaf does not name an acceptable peer")]
    Identity(#[source] PeerIdentityError),
}

impl IdentitySource {
    /// The identity a forwarded client chain proves: a workload of this
    /// workload's own trust domain, with a pod instance.
    ///
    /// `chain` is the leaf first, then any intermediates, as a proxy that
    /// terminated the client's mutual TLS forwards them. The chain is judged
    /// against the identity generation in use, the deny list of this source
    /// ([`IdentitySource::revoked_serials`]) and the clock of this source:
    /// the trust bundle, list and time every handshake of this source is
    /// judged against. That is why this is a method of the source and takes
    /// none of the three as an argument: a caller cannot pair a chain with a
    /// stale bundle, another list or another time.
    ///
    /// Only the anchors of this workload's own trust domain can vouch for
    /// the chain, and the leaf's SPIFFE ID must be in that domain. A leaf
    /// without a pod instance is refused: a forwarded identity is used to
    /// act for one instance of a workload.
    ///
    /// The result proves the chain, not possession of its key. The proxy
    /// that forwarded it saw the key used; this crate did not (see the
    /// [module documentation](self)).
    ///
    /// # Errors
    /// Returns the [`ForwardedPeerError`] of the first check that refuses.
    pub fn verify_forwarded_peer(
        &self,
        chain: &[CertificateDer<'_>],
    ) -> Result<PeerIdentity, ForwardedPeerError> {
        let peer = verify_chain(
            &self.current(),
            self.revoked_serials(),
            chain,
            self.clock().now(),
        )?;
        if peer.pod_uid().is_none() {
            return Err(ForwardedPeerError::Identity(
                PeerIdentityError::PodUidRequired,
            ));
        }
        Ok(peer)
    }
}

impl WorkloadIdentity {
    /// Validates the leaf and intermediates against the anchors of this
    /// workload's own trust domain, and against no other anchor in the
    /// bundle: a federated authority cannot vouch for an actor of the local
    /// domain (`TG-AUD-007`, `CC-SWARM-003`). The expected actor and pod come
    /// from verified exchange context. The result supplies a key to verify a
    /// proof.
    ///
    /// The chain is held to the deny list of the [`IdentitySource`] that
    /// installed this generation ([`IdentitySource::revoked_serials`]), as
    /// [`IdentitySource::verify_forwarded_peer`] holds it; a generation that
    /// no source installed has an empty list. The checks are the ones that
    /// method applies, in the same order (see the
    /// [module documentation](crate::forwarded)).
    ///
    /// # Errors
    /// Refuses missing, oversized, expired, untrusted, revoked or misbound
    /// chains and keys outside the product's signature algorithms.
    pub fn verify_forwarded_svid(
        &self,
        chain: &[CertificateDer<'_>],
        actor: &SpiffeId,
        pod: &PodUid,
        now: UnixMillis,
    ) -> Result<ForwardedSvid, ForwardedSvidError> {
        if actor.trust_domain() != self.spiffe_id().trust_domain() {
            return Err(ForwardedSvidError);
        }
        let peer = verify_chain(self, self.revoked_serials(), chain, now)
            .map_err(|_| ForwardedSvidError)?;
        if peer.spiffe_id() != actor || peer.pod_uid() != Some(pod) {
            return Err(ForwardedSvidError);
        }
        let leaf = chain.first().ok_or(ForwardedSvidError)?;
        let cert = webpki::EndEntityCert::try_from(leaf).map_err(|_| ForwardedSvidError)?;
        let key = PublicKey::from_spki_der(cert.subject_public_key_info().as_ref())
            .map_err(|_| ForwardedSvidError)?;
        Ok(ForwardedSvid {
            key,
            thumbprint: *peer.certificate_thumbprint(),
            not_before: peer.not_before(),
            not_after: peer.not_after(),
        })
    }
}

/// The checks both kinds of forwarded chain pass, in the order the module
/// documentation gives: against the anchors `identity` holds for its own
/// trust domain, the deny list `revoked`, and the time `now`.
fn verify_chain(
    identity: &WorkloadIdentity,
    revoked: &RevokedSerials,
    chain: &[CertificateDer<'_>],
    now: UnixMillis,
) -> Result<PeerIdentity, ForwardedPeerError> {
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or(ForwardedPeerError::NoCertificate)?;
    if chain.len() > MAX_CHAIN_CERTIFICATES {
        return Err(ForwardedPeerError::TooManyCertificates);
    }
    if chain
        .iter()
        .try_fold(0_usize, |n, cert| n.checked_add(cert.len()))
        .is_none_or(|bytes| bytes > MAX_IDENTITY_FILE_BYTES)
    {
        return Err(ForwardedPeerError::TooLarge);
    }
    // The TLS library judges validity in whole seconds, as in a handshake.
    let time = unix_time(now).ok_or(ForwardedPeerError::Untrusted)?;
    let own = identity.spiffe_id().trust_domain();
    identity
        .verify_client_for_domain(own, leaf, intermediates, time)
        .map_err(chain_refusal)?;
    revoked
        .check(leaf, intermediates)
        .map_err(|_| ForwardedPeerError::Revoked)?;
    let peer = PeerIdentity::from_validated_leaf(leaf).map_err(ForwardedPeerError::Identity)?;
    // The library's whole seconds let a leaf through for up to a second after
    // its `notAfter`; the identity is judged to the millisecond, as an open
    // connection is. (A `notBefore` is whole seconds too, so the library's
    // judgement of it is already exact.)
    if peer.is_expired_at(now) {
        return Err(ForwardedPeerError::Expired);
    }
    if peer.spiffe_id().trust_domain() != own {
        return Err(ForwardedPeerError::Identity(
            PeerIdentityError::TrustDomainNotAllowed,
        ));
    }
    Ok(peer)
}

/// The refusal for a chain the TLS library did not verify: its validity
/// period, or else anything else that failed.
fn chain_refusal(error: rustls::Error) -> ForwardedPeerError {
    let rustls::Error::InvalidCertificate(certificate) = error else {
        return ForwardedPeerError::Untrusted;
    };
    if matches!(
        certificate,
        CertificateError::Expired | CertificateError::ExpiredContext { .. }
    ) {
        ForwardedPeerError::Expired
    } else if matches!(
        certificate,
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }
    ) {
        ForwardedPeerError::NotYetValid
    } else {
        ForwardedPeerError::Untrusted
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::pki_types::pem::PemObject;
    use tatarus_core::{ManualClock, TrustDomain};
    use tatarus_devpki::{DevCa, IssuedIdentity, LeafTemplate};

    use super::*;
    use crate::tls::RevokedSerial;

    /// A whole second, so that certificate times (whole seconds) are exact.
    const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
    const HOUR: Duration = Duration::from_secs(3600);

    fn local() -> TrustDomain {
        TrustDomain::parse("corp.example").unwrap()
    }

    fn partner() -> TrustDomain {
        TrustDomain::parse("partner.example").unwrap()
    }

    fn agent() -> SpiffeId {
        SpiffeId::parse("spiffe://corp.example/ns/finance/sa/billing-agent").unwrap()
    }

    fn pod() -> PodUid {
        PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c01").unwrap()
    }

    fn der(issued: &IssuedIdentity) -> CertificateDer<'static> {
        CertificateDer::from(issued.certificate_der().to_vec())
    }

    /// The gateway's own identity, signed by `ca`, trusting `ca` alone.
    fn gateway(ca: &DevCa) -> WorkloadIdentity {
        let id = SpiffeId::parse("spiffe://corp.example/ns/edge/sa/gateway").unwrap();
        let own = ca.issue_workload(&id, Some(&pod()), HOUR, NOW).unwrap();
        WorkloadIdentity::from_pem(
            own.cert_chain_pem().as_bytes(),
            own.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap()
    }

    /// A source over `identity` whose clock reads `now`.
    fn source_at(identity: WorkloadIdentity, now: UnixMillis) -> Arc<IdentitySource> {
        IdentitySource::fixed(identity, Arc::new(ManualClock::new(now)))
    }

    /// The agent's leaf from `ca`, with a pod, valid for an hour from `NOW`.
    fn agent_leaf(ca: &DevCa) -> IssuedIdentity {
        ca.issue_workload(&agent(), Some(&pod()), HOUR, NOW)
            .unwrap()
    }

    #[test]
    fn a_chain_from_the_local_authority_names_its_workload_and_pod() {
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let leaf = agent_leaf(&ca);
        let peer = source.verify_forwarded_peer(&[der(&leaf)]).unwrap();
        assert_eq!(peer.spiffe_id(), &agent());
        assert_eq!(peer.pod_uid(), Some(&pod()));
        assert_eq!(
            peer.certificate_thumbprint(),
            &tatarus_crypto::sha256(leaf.certificate_der())
        );
    }

    #[test]
    fn a_leaf_of_another_trust_domain_is_refused_though_the_local_authority_signed_it() {
        // The development authority has no name constraints, so it signs a
        // SPIFFE ID of another domain; the chain verifies against the local
        // anchors and only the trust-domain rule refuses it.
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let foreign = SpiffeId::parse("spiffe://partner.example/ns/finance/sa/agent").unwrap();
        let leaf = ca
            .issue_unchecked(&LeafTemplate::workload(&foreign, Some(&pod()), HOUR, NOW))
            .unwrap();
        assert_eq!(
            source.verify_forwarded_peer(&[der(&leaf)]),
            Err(ForwardedPeerError::Identity(
                PeerIdentityError::TrustDomainNotAllowed
            ))
        );
    }

    #[test]
    fn a_federated_authority_cannot_vouch_for_a_local_workload() {
        let local_ca = DevCa::generate(&local()).unwrap();
        let partner_ca = DevCa::generate(&partner()).unwrap();
        let id = SpiffeId::parse("spiffe://corp.example/ns/edge/sa/gateway").unwrap();
        let own = local_ca
            .issue_workload(&id, Some(&pod()), HOUR, NOW)
            .unwrap();
        let mut bundles = BTreeMap::new();
        bundles.insert(local(), local_ca.bundle_pem().as_bytes().to_vec());
        bundles.insert(partner(), partner_ca.bundle_pem().as_bytes().to_vec());
        let federated = WorkloadIdentity::from_federated_pem(
            own.cert_chain_pem().as_bytes(),
            own.private_key_pem().as_bytes(),
            &bundles,
        )
        .unwrap();
        let source = source_at(federated, NOW);
        // The partner authority signs a local SPIFFE ID: the trust bundle as
        // a whole would verify it, the local anchors do not.
        let forged = partner_ca
            .issue_unchecked(&LeafTemplate::workload(&agent(), Some(&pod()), HOUR, NOW))
            .unwrap();
        assert_eq!(
            source.verify_forwarded_peer(&[der(&forged)]),
            Err(ForwardedPeerError::Untrusted)
        );
        // The same workload from the local authority is accepted.
        assert!(
            source
                .verify_forwarded_peer(&[der(&agent_leaf(&local_ca))])
                .is_ok()
        );
    }

    #[test]
    fn an_expired_leaf_is_refused() {
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let expired = ca.issue_expired(&agent(), Some(&pod()), NOW).unwrap();
        assert_eq!(
            source.verify_forwarded_peer(&[der(&expired)]),
            Err(ForwardedPeerError::Expired)
        );
    }

    #[test]
    fn a_leaf_is_refused_within_the_second_after_its_not_after() {
        // The TLS library reads half a second past `notAfter` as `notAfter`
        // itself and accepts; the identity is judged to the millisecond.
        let ca = DevCa::generate(&local()).unwrap();
        let mut template = LeafTemplate::workload(&agent(), Some(&pod()), HOUR, NOW);
        template.not_after = NOW;
        let leaf = ca.issue_unchecked(&template).unwrap();
        let clock = Arc::new(ManualClock::new(NOW));
        let source = IdentitySource::fixed(gateway(&ca), clock.clone());
        assert!(source.verify_forwarded_peer(&[der(&leaf)]).is_ok());
        clock.advance(Duration::from_millis(500));
        assert_eq!(
            source.verify_forwarded_peer(&[der(&leaf)]),
            Err(ForwardedPeerError::Expired)
        );
    }

    #[test]
    fn a_leaf_not_valid_yet_is_refused() {
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let early = ca.issue_not_yet_valid(&agent(), Some(&pod()), NOW).unwrap();
        assert_eq!(
            source.verify_forwarded_peer(&[der(&early)]),
            Err(ForwardedPeerError::NotYetValid)
        );
    }

    #[test]
    fn a_listed_leaf_is_refused_and_unlisting_it_restores_it() {
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let leaf = der(&agent_leaf(&ca));
        source
            .revoked_serials()
            .replace([RevokedSerial::of_certificate(&leaf).unwrap()]);
        assert_eq!(
            source.verify_forwarded_peer(std::slice::from_ref(&leaf)),
            Err(ForwardedPeerError::Revoked)
        );
        source.revoked_serials().replace([]);
        assert!(source.verify_forwarded_peer(&[leaf]).is_ok());
    }

    #[test]
    fn a_listed_intermediate_is_refused() {
        // The development authority signs leaves directly, so the chain's
        // second certificate is the authority itself, sent along as a client
        // may. It plays no part in the path, and it is still matched.
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let authority = CertificateDer::from_pem_slice(ca.bundle_pem().as_bytes()).unwrap();
        let chain = [der(&agent_leaf(&ca)), authority.clone()];
        assert!(source.verify_forwarded_peer(&chain).is_ok());
        source
            .revoked_serials()
            .replace([RevokedSerial::of_certificate(&authority).unwrap()]);
        assert_eq!(
            source.verify_forwarded_peer(&chain),
            Err(ForwardedPeerError::Revoked)
        );
    }

    #[test]
    fn a_leaf_without_a_pod_instance_is_refused() {
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let leaf = ca.issue_workload(&agent(), None, HOUR, NOW).unwrap();
        assert_eq!(
            source.verify_forwarded_peer(&[der(&leaf)]),
            Err(ForwardedPeerError::Identity(
                PeerIdentityError::PodUidRequired
            ))
        );
    }

    #[test]
    fn a_chain_of_too_many_certificates_is_refused() {
        // Eight extra copies of the authority: each is ignored by the path,
        // so only the count refuses them.
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let authority = CertificateDer::from_pem_slice(ca.bundle_pem().as_bytes()).unwrap();
        let mut chain = vec![der(&agent_leaf(&ca))];
        chain.extend(std::iter::repeat_n(authority, MAX_CHAIN_CERTIFICATES));
        assert_eq!(chain.len(), MAX_CHAIN_CERTIFICATES.checked_add(1).unwrap());
        assert_eq!(
            source.verify_forwarded_peer(&chain),
            Err(ForwardedPeerError::TooManyCertificates)
        );
        chain.pop();
        assert!(source.verify_forwarded_peer(&chain).is_ok());
    }

    #[test]
    fn a_chain_larger_than_the_limit_is_refused() {
        // Two certificates, the second a block of bytes no reader accepts:
        // the path ignores it, so only the size refuses it.
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let leaf = der(&agent_leaf(&ca));
        let filler = CertificateDer::from(vec![0_u8; MAX_IDENTITY_FILE_BYTES]);
        assert_eq!(
            source.verify_forwarded_peer(&[leaf.clone(), filler]),
            Err(ForwardedPeerError::TooLarge)
        );
        let room = MAX_IDENTITY_FILE_BYTES.checked_sub(leaf.len()).unwrap();
        let fits = CertificateDer::from(vec![0_u8; room]);
        assert!(source.verify_forwarded_peer(&[leaf, fits]).is_ok());
    }

    #[test]
    fn a_garbage_leaf_and_an_empty_chain_are_refused() {
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let garbage = CertificateDer::from(b"not a certificate".to_vec());
        assert_eq!(
            source.verify_forwarded_peer(&[garbage]),
            Err(ForwardedPeerError::Untrusted)
        );
        assert_eq!(
            source.verify_forwarded_peer(&[]),
            Err(ForwardedPeerError::NoCertificate)
        );
    }

    #[test]
    fn a_forwarded_svid_is_held_to_the_deny_list_of_its_source() {
        // The gap N5 left: the Token Service's check of an exchange's chain
        // did not consult the list.
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let leaf = der(&agent_leaf(&ca));
        let chain = std::slice::from_ref(&leaf);
        assert!(
            source
                .current()
                .verify_forwarded_svid(chain, &agent(), &pod(), NOW)
                .is_ok()
        );
        source
            .revoked_serials()
            .replace([RevokedSerial::of_certificate(&leaf).unwrap()]);
        assert!(
            source
                .current()
                .verify_forwarded_svid(chain, &agent(), &pod(), NOW)
                .is_err()
        );
    }

    #[test]
    fn a_replaced_generation_shares_the_deny_list_of_its_source() {
        let ca = DevCa::generate(&local()).unwrap();
        let source = source_at(gateway(&ca), NOW);
        let leaf = der(&agent_leaf(&ca));
        source
            .revoked_serials()
            .replace([RevokedSerial::of_certificate(&leaf).unwrap()]);
        source.replace_workload(gateway(&ca)).unwrap();
        let chain = std::slice::from_ref(&leaf);
        assert!(
            source
                .current()
                .verify_forwarded_svid(chain, &agent(), &pod(), NOW)
                .is_err()
        );
        assert_eq!(
            source.verify_forwarded_peer(chain),
            Err(ForwardedPeerError::Revoked)
        );
    }

    #[test]
    fn a_generation_loaded_or_reloaded_from_files_shares_the_deny_list_of_its_source() {
        use std::os::unix::fs::PermissionsExt;

        let ca = DevCa::generate(&local()).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let paths = crate::identity::IdentityPaths {
            certificate_chain: directory.path().join("svid.pem"),
            private_key: directory.path().join("svid.key"),
            trust_bundle: directory.path().join("bundle.pem"),
        };
        let gateway_id = SpiffeId::parse("spiffe://corp.example/ns/edge/sa/gateway").unwrap();
        let write = |issued: &IssuedIdentity| {
            std::fs::write(&paths.certificate_chain, issued.cert_chain_pem()).unwrap();
            std::fs::write(&paths.private_key, issued.private_key_pem()).unwrap();
            std::fs::set_permissions(&paths.private_key, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            std::fs::write(&paths.trust_bundle, ca.bundle_pem()).unwrap();
        };
        write(&ca.issue_workload(&gateway_id, None, HOUR, NOW).unwrap());
        let source =
            IdentitySource::from_files(paths.clone(), Arc::new(ManualClock::new(NOW))).unwrap();
        let leaf = der(&agent_leaf(&ca));
        let chain = std::slice::from_ref(&leaf);
        source
            .revoked_serials()
            .replace([RevokedSerial::of_certificate(&leaf).unwrap()]);
        assert!(
            source
                .current()
                .verify_forwarded_svid(chain, &agent(), &pod(), NOW)
                .is_err()
        );
        let first = *source.current().certificate_thumbprint();
        write(&ca.issue_workload(&gateway_id, None, HOUR, NOW).unwrap());
        source.reload().unwrap();
        assert_ne!(source.current().certificate_thumbprint(), &first);
        assert!(
            source
                .current()
                .verify_forwarded_svid(chain, &agent(), &pod(), NOW)
                .is_err()
        );
        source.revoked_serials().replace([]);
        assert!(
            source
                .current()
                .verify_forwarded_svid(chain, &agent(), &pod(), NOW)
                .is_ok()
        );
    }

    #[test]
    fn a_generation_no_source_installed_has_an_empty_list() {
        let ca = DevCa::generate(&local()).unwrap();
        let identity = gateway(&ca);
        assert!(identity.revoked_serials().is_empty());
        let leaf = der(&agent_leaf(&ca));
        assert!(
            identity
                .verify_forwarded_svid(&[leaf], &agent(), &pod(), NOW)
                .is_ok()
        );
    }

    #[test]
    fn the_source_clock_is_the_time_judged() {
        let ca = DevCa::generate(&local()).unwrap();
        let clock = Arc::new(ManualClock::new(NOW));
        let source = IdentitySource::fixed(gateway(&ca), clock.clone());
        let leaf = der(&agent_leaf(&ca));
        assert!(
            source
                .verify_forwarded_peer(std::slice::from_ref(&leaf))
                .is_ok()
        );
        clock.set(NOW.plus(HOUR).plus(Duration::from_secs(1)));
        assert_eq!(
            source.verify_forwarded_peer(&[leaf]),
            Err(ForwardedPeerError::Expired)
        );
    }
}
