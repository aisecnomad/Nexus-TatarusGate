//! Public-certificate-only egress identity source for keyless gateway token exchange.
//!
//! When Envoy and `tatarus-extproc-server` run in separate pods, mounting Envoy's
//! client private key inside the processing server violates strict per-workload
//! key isolation. [`EgressCertificateSource`] reads only Envoy's **public**
//! X.509-SVID certificate chain (never any private key), validates it against the
//! deployment trust domain and clock, pins its workload SPIFFE ID across rotations,
//! and supplies the verified public chain and leaf thumbprint so the Token Service
//! can bind child tokens (`cnf.x5t#S256`) to Envoy while the processor authenticates
//! under its own distinct SVID.

use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tatarus_core::{Clock, PodUid, Sha256Digest, SpiffeId, TrustDomain};
use tatarus_extproc::ForwardedActor;
use tatarus_revocation_state::local_file;
use tatarus_token_api::wire::MAX_CHAIN_CERTIFICATES;
use tokio::task::JoinHandle;

use crate::peer::{PeerCertificateError, read_leaf_der};

/// Maximum bytes read from a public PEM certificate chain file.
const MAX_CHAIN_PEM_BYTES: u64 = 128 * 1024;

/// Why an egress public certificate chain was refused.
#[derive(Debug, thiserror::Error)]
pub enum EgressCertError {
    /// The file could not be opened safely (missing, unsafe permissions, or wrong owner).
    #[error("could not open egress certificate chain: {0}")]
    Open(String),
    /// The file exceeds the 128 KiB PEM size limit.
    #[error("egress certificate chain exceeds size bound")]
    TooLarge,
    /// The PEM contains no certificates, too many certificates, trailing garbage,
    /// or a non-certificate block (such as a private key).
    #[error("egress certificate chain is not a valid PEM CERTIFICATE chain")]
    InvalidPem,
    /// The leaf certificate failed SPIFFE identity or validity checks.
    #[error("egress leaf certificate rejected: {0}")]
    Leaf(#[from] PeerCertificateError),
    /// The leaf certificate does not attest a pod instance UID.
    #[error("egress leaf certificate does not carry a pod UID")]
    MissingPodUid,
    /// A reloaded certificate names a different SPIFFE ID than the pinned startup identity.
    #[error("egress certificate reload attempted to change workload SPIFFE ID")]
    SpiffeIdChanged,
    /// The certificate chain could not be encoded as a [`ForwardedActor`].
    #[error("egress certificate chain exceeds wire bounds")]
    WireBounds,
}

/// One validated snapshot of Envoy's public X.509-SVID certificate chain.
#[derive(Clone)]
pub struct EgressCertificate {
    spiffe_id: SpiffeId,
    pod_uid: PodUid,
    thumbprint: Sha256Digest,
    actor: ForwardedActor,
}

impl fmt::Debug for EgressCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressCertificate")
            .field("spiffe_id", &self.spiffe_id)
            .field("pod_uid", &self.pod_uid)
            .field("thumbprint", &self.thumbprint)
            .finish()
    }
}

impl EgressCertificate {
    /// The egress gateway's SPIFFE ID.
    #[must_use]
    pub const fn spiffe_id(&self) -> &SpiffeId {
        &self.spiffe_id
    }

    /// The egress gateway's pod instance UID.
    #[must_use]
    pub const fn pod_uid(&self) -> &PodUid {
        &self.pod_uid
    }

    /// SHA-256 thumbprint of the leaf DER, which the Token Service binds into `cnf.x5t#S256`.
    #[must_use]
    pub const fn thumbprint(&self) -> &Sha256Digest {
        &self.thumbprint
    }

    /// Wire-ready public certificate chain for `ExchangeBody::egress`.
    #[must_use]
    pub fn as_forwarded_actor(&self) -> ForwardedActor {
        self.actor.clone()
    }
}

/// Reloadable source of Envoy's public X.509-SVID certificate chain (no private key).
pub struct EgressCertificateSource {
    path: PathBuf,
    trust_domain: TrustDomain,
    pinned_spiffe_id: SpiffeId,
    clock: Arc<dyn Clock>,
    current: RwLock<Arc<EgressCertificate>>,
}

impl fmt::Debug for EgressCertificateSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressCertificateSource")
            .field("path", &self.path)
            .field("pinned_spiffe_id", &self.pinned_spiffe_id)
            .finish_non_exhaustive()
    }
}

impl EgressCertificateSource {
    /// Loads and validates a public PEM certificate chain from `path` without touching
    /// any private key, pinning its SPIFFE ID for all subsequent reloads.
    ///
    /// # Errors
    /// Returns [`EgressCertError`] if the file is unreadable/untrusted, contains a
    /// non-certificate block (including a private key), fails X.509/SPIFFE validation,
    /// or lacks a pod UID.
    pub fn from_file(
        path: PathBuf,
        trust_domain: TrustDomain,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>, EgressCertError> {
        let cert = read_chain_file(&path, &trust_domain, clock.now())?;
        let pinned_spiffe_id = cert.spiffe_id.clone();
        Ok(Arc::new(Self {
            path,
            trust_domain,
            pinned_spiffe_id,
            clock,
            current: RwLock::new(Arc::new(cert)),
        }))
    }

    /// The currently active validated public egress certificate snapshot.
    #[must_use]
    pub fn current(&self) -> Arc<EgressCertificate> {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Re-reads the public certificate chain file and swaps it atomically if valid
    /// and matching the pinned SPIFFE ID. Any failure leaves the previous certificate
    /// in place.
    ///
    /// # Errors
    /// Returns [`EgressCertError`] on file, PEM, validation, or SPIFFE-ID drift errors.
    pub fn reload(&self) -> Result<(), EgressCertError> {
        let next = read_chain_file(&self.path, &self.trust_domain, self.clock.now())?;
        if next.spiffe_id != self.pinned_spiffe_id {
            return Err(EgressCertError::SpiffeIdChanged);
        }
        let mut guard = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Arc::new(next);
        Ok(())
    }

    /// Spawns a background task that periodically reloads the public certificate chain.
    #[must_use]
    pub fn spawn_reloader(self: &Arc<Self>, interval: Duration) -> JoinHandle<()> {
        let source = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                if let Err(error) = source.reload() {
                    tracing::warn!(%error, "egress public certificate reload failed; keeping previous certificate");
                }
            }
        })
    }
}

fn read_chain_file(
    path: &Path,
    trust_domain: &TrustDomain,
    now: tatarus_core::UnixMillis,
) -> Result<EgressCertificate, EgressCertError> {
    let file =
        local_file::open_trusted_read(path).map_err(|e| EgressCertError::Open(e.to_string()))?;
    let mut raw = Vec::new();
    file.take(MAX_CHAIN_PEM_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| EgressCertError::Open(e.to_string()))?;
    if u64::try_from(raw.len()).is_err_and(|_| true)
        || u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_CHAIN_PEM_BYTES
    {
        return Err(EgressCertError::TooLarge);
    }
    parse_chain_pem(&raw, trust_domain, now)
}

fn parse_chain_pem(
    pem: &[u8],
    trust_domain: &TrustDomain,
    now: tatarus_core::UnixMillis,
) -> Result<EgressCertificate, EgressCertError> {
    let mut rest = pem;
    let mut chain_der: Vec<Vec<u8>> = Vec::new();
    loop {
        while let Some((&first, tail)) = rest.split_first() {
            if first.is_ascii_whitespace() {
                rest = tail;
            } else {
                break;
            }
        }
        if rest.is_empty() {
            break;
        }
        let (remaining, block) =
            x509_parser::pem::parse_x509_pem(rest).map_err(|_| EgressCertError::InvalidPem)?;
        // Explicitly refuse any non-CERTIFICATE PEM block (such as PRIVATE KEY).
        if block.label != "CERTIFICATE" || block.contents.is_empty() {
            return Err(EgressCertError::InvalidPem);
        }
        if chain_der.len() >= MAX_CHAIN_CERTIFICATES {
            return Err(EgressCertError::InvalidPem);
        }
        chain_der.push(block.contents);
        rest = remaining;
    }
    let Some(leaf_der) = chain_der.first() else {
        return Err(EgressCertError::InvalidPem);
    };
    let peer = read_leaf_der(leaf_der, trust_domain, now)?;
    let pod_uid = peer
        .pod_uid()
        .cloned()
        .ok_or(EgressCertError::MissingPodUid)?;
    let actor = ForwardedActor::new(peer.spiffe_id().clone(), pod_uid.clone(), &chain_der)
        .map_err(|_| EgressCertError::WireBounds)?;
    Ok(EgressCertificate {
        spiffe_id: peer.spiffe_id().clone(),
        pod_uid,
        thumbprint: *peer.thumbprint(),
        actor,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use tatarus_core::{ManualClock, UnixMillis};
    use tatarus_devpki::DevCa;
    use tempfile::tempdir;

    use super::*;

    fn domain() -> TrustDomain {
        TrustDomain::parse("tatarus.example").unwrap()
    }

    fn spiffe(path: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://tatarus.example/{path}")).unwrap()
    }

    #[test]
    fn loads_public_chain_rotates_same_workload_and_refuses_private_key_or_drift() {
        let dir = tempdir().unwrap();
        let now = UnixMillis(1_760_000_000_000);
        let clock = Arc::new(ManualClock::new(now));
        let ca = DevCa::generate(&domain()).unwrap();
        let envoy_id = spiffe("ns/gateway/sa/envoy-client");
        let pod1 = PodUid::parse("11111111-1111-4111-8111-111111111111").unwrap();
        let pod2 = PodUid::parse("22222222-2222-4222-8222-222222222222").unwrap();
        let cert1 = ca
            .issue_workload(&envoy_id, Some(&pod1), Duration::from_secs(3600), now)
            .unwrap();
        let cert2 = ca
            .issue_workload(&envoy_id, Some(&pod2), Duration::from_secs(3600), now)
            .unwrap();
        let other = ca
            .issue_workload(
                &spiffe("ns/agents/sa/other"),
                Some(&pod1),
                Duration::from_secs(3600),
                now,
            )
            .unwrap();

        let path = dir.path().join("envoy.crt");
        fs::write(&path, cert1.cert_chain_pem()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();

        let source = EgressCertificateSource::from_file(path.clone(), domain(), clock).unwrap();
        assert_eq!(source.current().spiffe_id(), &envoy_id);
        assert_eq!(source.current().pod_uid(), &pod1);
        assert_eq!(
            *source.current().thumbprint(),
            tatarus_crypto::sha256(cert1.certificate_der())
        );

        // Rotate to a renewed cert for the same SPIFFE ID.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, cert2.cert_chain_pem()).unwrap();
        source.reload().unwrap();
        assert_eq!(source.current().pod_uid(), &pod2);
        assert_eq!(
            *source.current().thumbprint(),
            tatarus_crypto::sha256(cert2.certificate_der())
        );

        // Drift to another workload SPIFFE ID must fail closed and keep cert2.
        fs::write(&path, other.cert_chain_pem()).unwrap();
        assert!(matches!(
            source.reload(),
            Err(EgressCertError::SpiffeIdChanged)
        ));
        assert_eq!(source.current().pod_uid(), &pod2);

        // Concatenating a PRIVATE KEY block must fail closed.
        let combined = format!("{}\n{}", cert2.cert_chain_pem(), cert2.private_key_pem());
        fs::write(&path, combined).unwrap();
        assert!(matches!(source.reload(), Err(EgressCertError::InvalidPem)));
        assert_eq!(source.current().pod_uid(), &pod2);

        // Group-writable public cert file must fail closed.
        fs::write(&path, cert2.cert_chain_pem()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(matches!(source.reload(), Err(EgressCertError::Open(_))));
    }
}
