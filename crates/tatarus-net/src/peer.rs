//! Who is on the other end of a mutually authenticated connection.

use rustls::pki_types::CertificateDer;
use tatarus_core::{PodUid, Sha256Digest, SpiffeId, SpiffeIdError, UnixMillis};
use tatarus_crypto::PublicKey;

use crate::x509::{self, X509Error};

/// Why a certificate does not name an acceptable peer.
///
/// Every variant is a refusal. None of them says anything about the
/// certificate chain: chain validation happens before these rules and fails
/// with its own error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeerIdentityError {
    /// The TLS session has no peer certificate.
    #[error("the peer presented no certificate")]
    NoCertificate,
    /// The certificate could not be read, or the two certificate readers this
    /// crate uses disagree about its names.
    #[error("the peer certificate is malformed")]
    Malformed,
    /// The certificate lists more subject alternative names than this crate
    /// reads.
    #[error("the peer certificate lists too many subject alternative names")]
    TooManyNames,
    /// The certificate has no URI subject alternative name, so it carries no
    /// SPIFFE ID.
    #[error("the peer certificate has no URI subject alternative name")]
    NoUriName,
    /// The certificate has more than one URI subject alternative name. An
    /// X.509-SVID has exactly one. Choosing among several is how a parser
    /// that takes the first and one that takes the last come to see two
    /// different peers.
    #[error(
        "the peer certificate has {count} URI subject alternative names; exactly one is allowed"
    )]
    MultipleUriNames {
        /// How many URI names the certificate has.
        count: usize,
    },
    /// The single URI name is not a canonical SPIFFE ID of a workload.
    #[error("the URI name of the peer certificate is not a SPIFFE ID")]
    NotASpiffeId(#[source] SpiffeIdError),
    /// A DNS name claims the pod-instance suffix and is not a valid
    /// pod-instance name.
    #[error("a pod-instance DNS name of the peer certificate is malformed")]
    MalformedPodName,
    /// More than one DNS name carries a pod instance.
    #[error("the peer certificate names more than one pod instance")]
    MultiplePodNames,
    /// The SPIFFE ID is in a trust domain this listener does not accept.
    #[error("the trust domain of the peer is not allowed")]
    TrustDomainNotAllowed,
    /// The listener requires a pod instance and the certificate has none.
    #[error("the peer certificate carries no pod instance and one is required")]
    PodUidRequired,
    /// The server proved a SPIFFE ID other than the ones the client expects.
    #[error("the server is not one of the expected SPIFFE IDs")]
    UnexpectedServer,
}

impl From<X509Error> for PeerIdentityError {
    fn from(error: X509Error) -> Self {
        match error {
            X509Error::Malformed => Self::Malformed,
            X509Error::TooManyNames => Self::TooManyNames,
        }
    }
}

/// The identity a peer proved in a mutual TLS handshake.
///
/// A value of this type exists only for a certificate whose chain and
/// handshake signature this crate verified against the trust bundle, and whose
/// names passed the extraction rules. The fields are private and there is no
/// public constructor, so code that holds a `PeerIdentity` cannot have skipped
/// either step. It comes from the TLS session and from nothing else: never
/// from a header, a DNS name or a network address (Architecture
/// specification, "Identity and trust", identity rule 4).
///
/// A certificate chain that a request carries for a workload that did not
/// connect is checked by [`WorkloadIdentity::verify_forwarded_svid`](crate::WorkloadIdentity::verify_forwarded_svid)
/// and comes out as a [`ForwardedActor`](crate::ForwardedActor), which is a
/// different type: nothing has shown that such a workload holds the key, so it
/// cannot stand where a peer is required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    spiffe_id: SpiffeId,
    pod_uid: Option<PodUid>,
    certificate_thumbprint: Sha256Digest,
    public_key: Option<PublicKey>,
    not_before: UnixMillis,
    not_after: UnixMillis,
}

impl PeerIdentity {
    /// The SPIFFE ID of the workload.
    #[must_use]
    pub fn spiffe_id(&self) -> &SpiffeId {
        &self.spiffe_id
    }

    /// The pod instance the certificate was issued to, when it names one.
    #[must_use]
    pub fn pod_uid(&self) -> Option<&PodUid> {
        self.pod_uid.as_ref()
    }

    /// SHA-256 over the DER encoding of the leaf certificate. Encoded as
    /// base64url without padding it is the `x5t#S256` confirmation value of
    /// RFC 8705, which a certificate-bound token is compared against.
    #[must_use]
    pub fn certificate_thumbprint(&self) -> &Sha256Digest {
        &self.certificate_thumbprint
    }

    /// The public key of the peer's leaf certificate, when it uses one of the
    /// product's signature algorithms (P-256 / ES256 or Ed25519).
    ///
    /// Extracted directly from the validated leaf certificate's
    /// `SubjectPublicKeyInfo`, so callers binding request proofs to the live
    /// mutual-TLS peer never rely on an unverified key embedded in a request
    /// header.
    #[must_use]
    pub fn public_key(&self) -> Option<&PublicKey> {
        self.public_key.as_ref()
    }

    /// The start of the certificate's validity period.
    #[must_use]
    pub fn not_before(&self) -> UnixMillis {
        self.not_before
    }

    /// The end of the certificate's validity period.
    ///
    /// The handshake checked the period once. A connection can outlive it.
    /// [`serve`](crate::server::serve) checks again for every request and
    /// closes the connection when the period ends; a caller that drives a
    /// connection itself checks with [`PeerIdentity::is_expired_at`] before it
    /// relies on the identity.
    #[must_use]
    pub fn not_after(&self) -> UnixMillis {
        self.not_after
    }

    /// Whether the certificate's validity period has ended at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: UnixMillis) -> bool {
        now > self.not_after
    }

    /// Applies the extraction rules to a validated leaf certificate without
    /// intermediates. Prefer [`Self::from_validated_chain`] whenever
    /// intermediate certificates are present so an intermediate expiring
    /// earlier than the leaf bounds [`Self::not_after`] (`N3`).
    pub(crate) fn from_validated_leaf(
        leaf: &CertificateDer<'_>,
    ) -> Result<Self, PeerIdentityError> {
        Self::from_validated_chain(leaf, &[])
    }

    /// Applies the extraction rules to a validated certificate chain
    /// (`leaf` plus `intermediates`) and narrows the tracked validity window
    /// to the intersection of every certificate in the chain (`N3`).
    ///
    /// The caller has validated the certificate chain. This function trusts
    /// the certificate's contents for exactly that reason and must never be
    /// called on a certificate that has not been through chain validation.
    ///
    /// The rules, each a refusal when broken:
    /// 1. exactly one URI subject alternative name on the leaf,
    /// 2. which parses as a canonical workload SPIFFE ID,
    /// 3. at most one DNS name with the pod-instance suffix, and it parses
    ///    with [`PodUid::from_dns_san`],
    /// 4. every intermediate certificate parses cleanly and narrows the
    ///    tracked `[not_before, not_after]` interval.
    pub(crate) fn from_validated_chain(
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<Self, PeerIdentityError> {
        let facts = x509::leaf_facts(leaf.as_ref())?;

        let uri = match facts.uri_names.as_slice() {
            [] => return Err(PeerIdentityError::NoUriName),
            [one] => std::str::from_utf8(one).map_err(|_| PeerIdentityError::Malformed)?,
            many => return Err(PeerIdentityError::MultipleUriNames { count: many.len() }),
        };
        let spiffe_id = SpiffeId::parse(uri).map_err(PeerIdentityError::NotASpiffeId)?;

        // The reader that validated the chain must see the same single URI.
        // Two readers that disagree about a certificate's names are the
        // precondition of an identity confusion, so disagreement is refused.
        let parsed =
            webpki::EndEntityCert::try_from(leaf).map_err(|_| PeerIdentityError::Malformed)?;
        let mut seen_by_webpki = parsed.valid_uri_names();
        if seen_by_webpki.next() != Some(uri) || seen_by_webpki.next().is_some() {
            return Err(PeerIdentityError::Malformed);
        }

        let public_key = PublicKey::from_spki_der(parsed.subject_public_key_info().as_ref()).ok();

        let mut pod_uid = None;
        for name in &facts.dns_names {
            let name = std::str::from_utf8(name).map_err(|_| PeerIdentityError::Malformed)?;
            if !claims_pod_suffix(name) {
                continue;
            }
            let parsed = PodUid::from_dns_san(name).ok_or(PeerIdentityError::MalformedPodName)?;
            if pod_uid.replace(parsed).is_some() {
                return Err(PeerIdentityError::MultiplePodNames);
            }
        }

        let mut not_before = facts.not_before;
        let mut not_after = facts.not_after;
        for intermediate in intermediates {
            let (ca_not_before, ca_not_after) = x509::validity_window(intermediate.as_ref())?;
            not_before = not_before.max(ca_not_before);
            not_after = not_after.min(ca_not_after);
        }

        Ok(Self {
            spiffe_id,
            pod_uid,
            certificate_thumbprint: tatarus_crypto::sha256(leaf.as_ref()),
            public_key,
            not_before,
            not_after,
        })
    }
}

/// Whether a DNS name claims to carry a pod instance.
///
/// DNS names compare without regard to case and may end in a dot, so the
/// claim is recognised in every spelling. Only the one canonical spelling then
/// parses, which makes any other spelling a refusal instead of a name that
/// slips past as unrelated.
fn claims_pod_suffix(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    let trimmed = lowered.trim_end_matches('.');
    let apex = PodUid::SAN_SUFFIX.trim_start_matches('.');
    trimmed.ends_with(PodUid::SAN_SUFFIX) || trimmed == apex
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;
    use tatarus_core::TrustDomain;
    use tatarus_devpki::{DevCa, LeafTemplate};
    use x509_parser::prelude::{FromDer, X509Certificate};

    use super::*;

    const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
    const HOUR: Duration = Duration::from_secs(3600);
    const AGENT: &str = "spiffe://dev.example/ns/agents/sa/demo";
    const POD: &str = "8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33";

    fn ca() -> DevCa {
        DevCa::generate(&TrustDomain::parse("dev.example").unwrap()).unwrap()
    }

    fn template() -> LeafTemplate {
        LeafTemplate::workload(&SpiffeId::parse(AGENT).unwrap(), None, HOUR, NOW)
    }

    fn identify(ca: &DevCa, template: &LeafTemplate) -> Result<PeerIdentity, PeerIdentityError> {
        let issued = ca.issue_unchecked(template).unwrap();
        PeerIdentity::from_validated_leaf(&CertificateDer::from(issued.certificate_der()))
    }

    #[test]
    fn a_workload_certificate_yields_its_identity() {
        let ca = ca();
        let id = SpiffeId::parse(AGENT).unwrap();
        let pod = PodUid::parse(POD).unwrap();
        let issued = ca.issue_workload(&id, Some(&pod), HOUR, NOW).unwrap();
        let peer =
            PeerIdentity::from_validated_leaf(&CertificateDer::from(issued.certificate_der()))
                .unwrap();
        assert_eq!(peer.spiffe_id(), &id);
        assert_eq!(peer.pod_uid(), Some(&pod));
        assert_eq!(
            peer.certificate_thumbprint(),
            &tatarus_crypto::sha256(issued.certificate_der())
        );
        assert_eq!(peer.not_after(), NOW.plus(HOUR));
        assert_eq!(peer.not_before(), NOW.minus(tatarus_devpki::BACKDATE));
        assert!(!peer.is_expired_at(NOW.plus(HOUR)));
        assert!(peer.is_expired_at(NOW.plus(HOUR).plus(Duration::from_millis(1))));
    }

    #[test]
    fn a_certificate_without_a_pod_name_has_no_pod_instance() {
        let peer = identify(&ca(), &template()).unwrap();
        assert_eq!(peer.pod_uid(), None);
    }

    #[test]
    fn unrelated_dns_names_are_ignored() {
        let mut t = template();
        t.dns_names = vec![
            "agent.dev.example".to_owned(),
            format!("{POD}.pod.tatarusgate.internal"),
        ];
        let peer = identify(&ca(), &t).unwrap();
        assert_eq!(peer.pod_uid().unwrap().as_str(), POD);
    }

    #[test]
    fn zero_or_several_uri_names_are_refused() {
        let ca = ca();
        let mut none = template();
        none.uri_names.clear();
        none.dns_names = vec!["agent.dev.example".to_owned()];
        assert_eq!(identify(&ca, &none), Err(PeerIdentityError::NoUriName));

        let mut bare = template();
        bare.uri_names.clear();
        assert_eq!(identify(&ca, &bare), Err(PeerIdentityError::NoUriName));

        // The order must not matter: neither the first nor the last wins.
        for names in [
            vec![AGENT, "spiffe://dev.example/ns/agents/sa/other"],
            vec!["spiffe://dev.example/ns/agents/sa/other", AGENT],
            vec![AGENT, AGENT],
            vec![AGENT, "https://example.com/"],
        ] {
            let mut two = template();
            two.uri_names = names.into_iter().map(str::to_owned).collect();
            assert_eq!(
                identify(&ca, &two),
                Err(PeerIdentityError::MultipleUriNames { count: 2 })
            );
        }
    }

    #[test]
    fn a_uri_name_that_is_not_a_canonical_spiffe_id_is_refused() {
        let ca = ca();
        for bad in [
            "https://dev.example/ns/agents/sa/demo",
            "spiffe://dev.example",
            "spiffe://DEV.example/ns/agents/sa/demo",
            "spiffe://dev.example/ns/agents/sa/demo?x=1",
            "spiffe://dev.example/ns/../sa/demo",
            "spiffe://dev.example/ns/agents/sa/demo/",
        ] {
            let mut t = template();
            t.uri_names = vec![bad.to_owned()];
            assert!(
                matches!(identify(&ca, &t), Err(PeerIdentityError::NotASpiffeId(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_malformed_pod_name_is_refused_in_every_spelling() {
        let ca = ca();
        for bad in [
            "pod.tatarusgate.internal",
            "a.b.pod.tatarusgate.internal",
            "-a.pod.tatarusgate.internal",
            "A.pod.tatarusgate.internal",
            "a.POD.tatarusgate.internal",
            "a.pod.tatarusgate.INTERNAL",
            "a.pod.tatarusgate.internal.",
            "*.pod.tatarusgate.internal",
        ] {
            let mut t = template();
            t.dns_names = vec![bad.to_owned()];
            assert_eq!(
                identify(&ca, &t),
                Err(PeerIdentityError::MalformedPodName),
                "{bad}"
            );
        }
    }

    #[test]
    fn two_pod_names_are_refused() {
        let mut t = template();
        t.dns_names = vec![
            "a.pod.tatarusgate.internal".to_owned(),
            "b.pod.tatarusgate.internal".to_owned(),
        ];
        assert_eq!(
            identify(&ca(), &t),
            Err(PeerIdentityError::MultiplePodNames)
        );
        // The same instance twice is still two names.
        t.dns_names = vec![
            "a.pod.tatarusgate.internal".to_owned(),
            "a.pod.tatarusgate.internal".to_owned(),
        ];
        assert_eq!(
            identify(&ca(), &t),
            Err(PeerIdentityError::MultiplePodNames)
        );
    }

    #[test]
    fn sixteen_uri_names_are_counted_not_truncated() {
        let mut t = template();
        t.dns_names = (0..16).map(|i| format!("host{i}.dev.example")).collect();
        t.uri_names = (0..16)
            .map(|i| format!("spiffe://dev.example/w{i}"))
            .collect();
        assert_eq!(
            identify(&ca(), &t),
            Err(PeerIdentityError::MultipleUriNames { count: 16 })
        );
    }

    #[test]
    fn bytes_that_are_not_a_certificate_are_refused() {
        for bad in [&b""[..], b"not a certificate", &[0x30, 0x00]] {
            assert_eq!(
                PeerIdentity::from_validated_leaf(&CertificateDer::from(bad)),
                Err(PeerIdentityError::Malformed)
            );
        }
    }

    #[test]
    fn names_agree_with_an_independent_x509_parser() {
        use x509_parser::extensions::GeneralName;
        let ca = ca();
        let mut t = template();
        t.dns_names = vec![
            "agent.dev.example".to_owned(),
            format!("{POD}.pod.tatarusgate.internal"),
        ];
        let issued = ca.issue_unchecked(&t).unwrap();
        let facts = x509::leaf_facts(issued.certificate_der()).unwrap();
        let (_, parsed) = X509Certificate::from_der(issued.certificate_der()).unwrap();
        let san = parsed.subject_alternative_name().unwrap().unwrap();
        let mut uris = Vec::new();
        let mut dns = Vec::new();
        for name in &san.value.general_names {
            if let GeneralName::URI(uri) = name {
                uris.push(uri.as_bytes());
            } else if let GeneralName::DNSName(name) = name {
                dns.push(name.as_bytes());
            }
        }
        assert_eq!(facts.uri_names, uris);
        assert_eq!(facts.dns_names, dns);
        assert_eq!(
            facts.not_after.as_secs(),
            parsed.validity().not_after.timestamp()
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        /// The validity end read by this crate equals the one the issuer
        /// wrote and the one an independent parser reads, across both time
        /// encodings (UTCTime before 2050, GeneralizedTime from 2050).
        #[test]
        fn validity_end_round_trips_through_an_independent_encoder_and_parser(
            not_after_secs in 1_i64..253_402_300_799,
        ) {
            let ca = ca();
            let mut t = template();
            t.not_before = UnixMillis(0);
            t.not_after = UnixMillis::from_secs(not_after_secs);
            let issued = ca.issue_unchecked(&t).unwrap();
            let peer = PeerIdentity::from_validated_leaf(&CertificateDer::from(issued.certificate_der())).unwrap();
            let (_, parsed) = X509Certificate::from_der(issued.certificate_der()).unwrap();
            prop_assert_eq!(peer.not_after().as_secs(), not_after_secs);
            prop_assert_eq!(peer.not_after().as_secs(), parsed.validity().not_after.timestamp());
        }

        /// Any pod UID the vocabulary accepts survives the trip through a
        /// certificate, and the SPIFFE ID comes back unchanged.
        #[test]
        fn pod_instance_round_trips_through_a_certificate(
            uid in "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?",
            account in "[a-zA-Z0-9._-]{1,40}",
        ) {
            prop_assume!(account != "." && account != "..");
            let ca = ca();
            let id = SpiffeId::parse(&format!("spiffe://dev.example/ns/agents/sa/{account}")).unwrap();
            let pod = PodUid::parse(&uid).unwrap();
            let issued = ca.issue_workload(&id, Some(&pod), HOUR, NOW).unwrap();
            let peer = PeerIdentity::from_validated_leaf(&CertificateDer::from(issued.certificate_der())).unwrap();
            prop_assert_eq!(peer.spiffe_id(), &id);
            prop_assert_eq!(peer.pod_uid(), Some(&pod));
        }
    }

    #[test]
    fn an_intermediate_expiring_before_the_leaf_bounds_peer_validity() {
        let ca = ca();
        let mut long_leaf = template();
        long_leaf.not_before = NOW;
        long_leaf.not_after = NOW.plus(Duration::from_secs(24 * 3600));
        let leaf = ca.issue_unchecked(&long_leaf).unwrap();

        let mut short_intermediate = template();
        short_intermediate.not_before = NOW.plus(Duration::from_secs(60));
        short_intermediate.not_after = NOW.plus(Duration::from_secs(600));
        let intermediate = ca.issue_unchecked(&short_intermediate).unwrap();

        let peer = PeerIdentity::from_validated_chain(
            &CertificateDer::from(leaf.certificate_der()),
            &[CertificateDer::from(intermediate.certificate_der())],
        )
        .unwrap();
        assert_eq!(peer.not_before(), short_intermediate.not_before);
        assert_eq!(peer.not_after(), short_intermediate.not_after);
        assert!(!peer.is_expired_at(short_intermediate.not_after));
        assert!(peer.is_expired_at(short_intermediate.not_after.plus(Duration::from_millis(1))));
    }

    #[test]
    fn leaf_public_key_matches_independent_spki_parser() {
        let ca = ca();
        let id = SpiffeId::parse(AGENT).unwrap();
        let pod = PodUid::parse(POD).unwrap();
        let issued = ca.issue_workload(&id, Some(&pod), HOUR, NOW).unwrap();
        let peer =
            PeerIdentity::from_validated_leaf(&CertificateDer::from(issued.certificate_der()))
                .unwrap();
        let (_, parsed) = X509Certificate::from_der(issued.certificate_der()).unwrap();
        let expected = PublicKey::from_spki_der(parsed.public_key().raw).unwrap();
        assert_eq!(peer.public_key(), Some(&expected));
    }
}
