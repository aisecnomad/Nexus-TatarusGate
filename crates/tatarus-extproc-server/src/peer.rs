//! The caller's identity, from the certificate Envoy forwards.
//!
//! The caller terminates TLS at Envoy, not at this server. Envoy validated
//! the chain against the trust bundle its listener is configured with, and
//! forwards the leaf certificate in `CheckRequest.attributes.source.certificate`
//! when the `ext_authz` filter has `include_peer_certificate: true`. This
//! module reads that leaf the way `tatarus-net` reads a leaf on its own
//! connections: exactly one URI subject alternative name, a workload SPIFFE
//! ID in the trust domain the server is configured for; at most one DNS
//! name with the pod suffix, which is the pod UID; and a validity period
//! that includes now. The thumbprint of the DER is what a token's `cnf`
//! must match.
//!
//! What this module trusts, and why it may: the certificate reached this
//! server from Envoy over mutual TLS, and Envoy is the enforcement point's
//! own data plane. A caller cannot put a certificate in the attribute, it
//! can only present one on its connection, and Envoy validated the chain
//! before forwarding the leaf. The one check Envoy does not make, that the
//! leaf is in the trust domain this route governs, is made here. Where
//! the certificate is absent the call has no workload caller, and gate 1
//! refuses it unless the route takes edge users.

use std::fmt;
use std::sync::Arc;

use tatarus_core::{PodUid, Sha256Digest, SpiffeId, TrustDomain, UnixMillis};
use tatarus_pep::Caller;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;
use x509_parser::prelude::X509Certificate;

/// The identity a forwarded certificate carries.
#[derive(Clone, PartialEq, Eq)]
pub struct PresentedPeer {
    spiffe_id: SpiffeId,
    pod_uid: Option<PodUid>,
    thumbprint: Sha256Digest,
    /// The leaf as Envoy forwarded it. The token exchange forwards it to the
    /// Token Service, which checks it against its own trust bundle for this
    /// identity and pod (ADR 0006).
    leaf: Arc<[u8]>,
}

impl fmt::Debug for PresentedPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentedPeer")
            .field("spiffe_id", &self.spiffe_id)
            .field("pod_uid", &self.pod_uid)
            .field("thumbprint", &self.thumbprint)
            .finish_non_exhaustive()
    }
}

impl PresentedPeer {
    /// The workload's SPIFFE ID.
    #[must_use]
    pub const fn spiffe_id(&self) -> &SpiffeId {
        &self.spiffe_id
    }

    /// The pod instance, when the certificate attests one.
    #[must_use]
    pub const fn pod_uid(&self) -> Option<&PodUid> {
        self.pod_uid.as_ref()
    }

    /// SHA-256 of the leaf's DER, as a token's `cnf` names it.
    #[must_use]
    pub const fn thumbprint(&self) -> &Sha256Digest {
        &self.thumbprint
    }

    /// The leaf's DER, as Envoy forwarded it.
    #[must_use]
    pub fn leaf_der(&self) -> &[u8] {
        &self.leaf
    }

    /// The caller gate 1 sees.
    #[must_use]
    pub fn caller(&self) -> Caller {
        Caller::Workload {
            id: self.spiffe_id.clone(),
            instance: self.pod_uid.clone(),
        }
    }
}

/// Why a forwarded certificate yields no identity.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeerCertificateError {
    /// The attribute is not URL-encoded PEM of one certificate.
    #[error("the forwarded certificate is not one URL-encoded PEM certificate")]
    NotPem,
    /// The DER does not parse.
    #[error("the forwarded certificate does not parse")]
    Malformed,
    /// There is not exactly one URI subject alternative name.
    #[error("the certificate has {count} URI names; exactly one is required")]
    UriNames {
        /// How many there are.
        count: usize,
    },
    /// The URI name is not a workload SPIFFE ID.
    #[error("the certificate's URI name is not a workload SPIFFE ID")]
    NotASpiffeId,
    /// The SPIFFE ID is in another trust domain.
    #[error("the certificate is issued in another trust domain")]
    ForeignTrustDomain,
    /// A DNS name claims the pod suffix and does not parse, or two do.
    #[error("the certificate's pod name is malformed or repeated")]
    PodName,
    /// Now is outside the validity period.
    #[error("the certificate is not valid now")]
    NotValidNow,
}

/// Reads the caller's identity from the `source.certificate` attribute.
///
/// # Errors
/// Any rule in the module documentation that the certificate breaks.
pub fn read_forwarded_certificate(
    attribute: &str,
    trust_domain: &TrustDomain,
    now: UnixMillis,
) -> Result<PresentedPeer, PeerCertificateError> {
    let pem = percent_decode(attribute).ok_or(PeerCertificateError::NotPem)?;
    let (rest, document) =
        x509_parser::pem::parse_x509_pem(&pem).map_err(|_| PeerCertificateError::NotPem)?;
    if document.label != "CERTIFICATE" || !rest.iter().all(u8::is_ascii_whitespace) {
        return Err(PeerCertificateError::NotPem);
    }
    read_leaf_der(&document.contents, trust_domain, now)
}

/// Reads the caller's identity from a leaf certificate's DER.
///
/// # Errors
/// As [`read_forwarded_certificate`], except [`PeerCertificateError::NotPem`].
pub fn read_leaf_der(
    der: &[u8],
    trust_domain: &TrustDomain,
    now: UnixMillis,
) -> Result<PresentedPeer, PeerCertificateError> {
    let (rest, certificate) =
        X509Certificate::from_der(der).map_err(|_| PeerCertificateError::Malformed)?;
    if !rest.is_empty() {
        return Err(PeerCertificateError::Malformed);
    }

    if let Some(bc) = certificate
        .basic_constraints()
        .map_err(|_| PeerCertificateError::Malformed)?
        && bc.value.ca
    {
        return Err(PeerCertificateError::Malformed);
    }
    // A conforming authority sets `keyCertSign` only with `cA`; a certificate
    // that claims it without is no leaf either.
    if let Some(usage) = certificate
        .key_usage()
        .map_err(|_| PeerCertificateError::Malformed)?
        && usage.value.key_cert_sign()
    {
        return Err(PeerCertificateError::Malformed);
    }

    let validity = certificate.validity();
    let not_before = UnixMillis(validity.not_before.timestamp().saturating_mul(1000));
    let not_after = UnixMillis(validity.not_after.timestamp().saturating_mul(1000));
    if now < not_before || now >= not_after {
        return Err(PeerCertificateError::NotValidNow);
    }

    let san = certificate
        .subject_alternative_name()
        .map_err(|_| PeerCertificateError::Malformed)?;
    let names: &[GeneralName<'_>] = san.map_or(&[], |ext| ext.value.general_names.as_slice());

    let mut uris = names.iter().filter_map(|name| match name {
        GeneralName::URI(uri) => Some(*uri),
        GeneralName::OtherName(..)
        | GeneralName::RFC822Name(_)
        | GeneralName::DNSName(_)
        | GeneralName::X400Address(_)
        | GeneralName::DirectoryName(_)
        | GeneralName::EDIPartyName(_)
        | GeneralName::IPAddress(_)
        | GeneralName::RegisteredID(_)
        | GeneralName::Invalid(..) => None,
    });
    let uri = match (uris.next(), uris.next()) {
        (Some(one), None) => one,
        (None, _) => return Err(PeerCertificateError::UriNames { count: 0 }),
        (Some(_), Some(_)) => {
            return Err(PeerCertificateError::UriNames {
                count: 2_usize.saturating_add(uris.count()),
            });
        }
    };
    let spiffe_id = SpiffeId::parse(uri).map_err(|_| PeerCertificateError::NotASpiffeId)?;
    if spiffe_id.trust_domain() != trust_domain.as_str() {
        return Err(PeerCertificateError::ForeignTrustDomain);
    }

    let mut pod_uid = None;
    for name in names {
        let GeneralName::DNSName(dns) = name else {
            continue;
        };
        if !claims_pod_suffix(dns) {
            continue;
        }
        let parsed = PodUid::from_dns_san(dns).ok_or(PeerCertificateError::PodName)?;
        if pod_uid.replace(parsed).is_some() {
            return Err(PeerCertificateError::PodName);
        }
    }

    Ok(PresentedPeer {
        spiffe_id,
        pod_uid,
        thumbprint: tatarus_crypto::sha256(der),
        leaf: Arc::from(der),
    })
}

/// Whether a DNS name is in the pod namespace, in any case or with a
/// trailing dot. Such a name must then parse; a lookalike is refused
/// rather than ignored, as in `tatarus-net`.
fn claims_pod_suffix(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    let trimmed = lowered.trim_end_matches('.');
    let apex = PodUid::SAN_SUFFIX.trim_start_matches('.');
    trimmed.ends_with(PodUid::SAN_SUFFIX) || trimmed == apex
}

/// Decodes `%XX` escapes and `+` as space, which is how Envoy encodes the
/// PEM. Returns `None` on a malformed escape.
fn percent_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'%' => {
                let hi = hex_value(*bytes.get(i.checked_add(1)?)?)?;
                let lo = hex_value(*bytes.get(i.checked_add(2)?)?)?;
                out.push(hi << 4 | lo);
                i = i.checked_add(3)?;
            }
            b'+' => {
                out.push(b' ');
                i = i.checked_add(1)?;
            }
            other => {
                out.push(other);
                i = i.checked_add(1)?;
            }
        }
    }
    Some(out)
}

const fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// Encodes a PEM the way Envoy does for `source.certificate`, for tests
/// and tools that stand in for Envoy.
#[must_use]
pub fn percent_encode(pem: &str) -> String {
    let mut out = String::with_capacity(pem.len().saturating_mul(3));
    for b in pem.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_round_trips_and_refuses_broken_escapes() {
        let pem = "-----BEGIN CERTIFICATE-----\nAB+/=\n-----END CERTIFICATE-----\n";
        assert_eq!(
            percent_decode(&percent_encode(pem)),
            Some(pem.as_bytes().to_vec())
        );
        assert_eq!(percent_decode("a+b"), Some(b"a b".to_vec()));
        assert_eq!(percent_decode("%4"), None);
        assert_eq!(percent_decode("%zz"), None);
    }

    #[test]
    fn a_certificate_that_can_issue_certificates_is_not_a_leaf() {
        let trust_domain = TrustDomain::parse("example.org").unwrap();
        let ca = tatarus_devpki::DevCa::generate(&trust_domain).unwrap();
        let now = UnixMillis(1_800_000_000_000);
        let spiffe_id = SpiffeId::parse("spiffe://example.org/ns/tatarus/sa/caller").unwrap();
        let valid_for = std::time::Duration::from_secs(60 * 60);

        // The authority's own certificate: `cA` is true. Without the check it
        // would be refused for its missing URI name, not as malformed.
        let (_, authority) = x509_parser::pem::parse_x509_pem(ca.bundle_pem().as_bytes()).unwrap();
        assert!(matches!(
            read_leaf_der(&authority.contents, &trust_domain, now),
            Err(PeerCertificateError::Malformed)
        ));

        // A leaf that is not an authority but claims `keyCertSign`.
        let signer = ca
            .issue_with_key_cert_sign(&spiffe_id, None, valid_for, now)
            .unwrap();
        assert!(matches!(
            read_leaf_der(signer.certificate_der(), &trust_domain, now),
            Err(PeerCertificateError::Malformed)
        ));

        // An ordinary workload leaf, `cA` explicitly false, passes.
        let leaf = ca.issue_workload(&spiffe_id, None, valid_for, now).unwrap();
        let peer = read_leaf_der(leaf.certificate_der(), &trust_domain, now).unwrap();
        assert_eq!(peer.spiffe_id, spiffe_id);
    }

    #[test]
    fn a_pod_suffix_is_claimed_in_any_case() {
        assert!(claims_pod_suffix("abc.POD.tatarusgate.internal."));
        assert!(claims_pod_suffix("pod.tatarusgate.internal"));
        assert!(!claims_pod_suffix("pod.tatarusgate.internal.example"));
    }
}
