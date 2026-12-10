//! Check a forwarded X.509-SVID against the Token Service's own trust bundle.
//! Possession is established separately by the signature on the exchange.

use rustls::pki_types::{CertificateDer, UnixTime};
use std::time::Duration;
use tatarus_core::{PodUid, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::sig::PublicKey;

use crate::identity::{MAX_CHAIN_CERTIFICATES, MAX_IDENTITY_FILE_BYTES, WorkloadIdentity};
use crate::peer::PeerIdentity;

/// The subject key and certificate bounds after chain and workload checks.
pub struct ForwardedSvid {
    key: PublicKey,
    thumbprint: Sha256Digest,
    not_before: UnixMillis,
    not_after: UnixMillis,
    peer: PeerIdentity,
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

    /// The identity the validated leaf names, as the same extraction rules
    /// read it from a certificate presented on a connection. It exists only
    /// for a chain that [`WorkloadIdentity::verify_forwarded_svid`] accepted
    /// for the actor and pod it was asked about, so a service that has no
    /// connection from the actor can still hold the actor as a
    /// [`PeerIdentity`]. It carries no proof of possession: that is the
    /// signature on the exchange, checked separately.
    #[must_use]
    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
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

impl WorkloadIdentity {
    /// Validates the leaf and intermediates against the anchors of this
    /// workload's own trust domain, and against no other anchor in the
    /// bundle: a federated authority cannot vouch for an actor of the local
    /// domain (`TG-AUD-007`, `CC-SWARM-003`). The expected actor and pod come
    /// from verified exchange context. The result supplies a key to verify a
    /// proof.
    ///
    /// # Errors
    /// Refuses missing, oversized, expired, untrusted or misbound chains and
    /// keys outside the product's signature algorithms.
    pub fn verify_forwarded_svid(
        &self,
        chain: &[CertificateDer<'_>],
        actor: &SpiffeId,
        pod: &PodUid,
        now: UnixMillis,
    ) -> Result<ForwardedSvid, ForwardedSvidError> {
        if actor.trust_domain() != self.spiffe_id().trust_domain()
            || chain.len() > MAX_CHAIN_CERTIFICATES
            || chain
                .iter()
                .try_fold(0_usize, |n, cert| n.checked_add(cert.len()))
                .is_none_or(|bytes| bytes > MAX_IDENTITY_FILE_BYTES)
        {
            return Err(ForwardedSvidError);
        }
        let (leaf, intermediates) = chain.split_first().ok_or(ForwardedSvidError)?;
        let seconds = u64::try_from(now.as_secs()).map_err(|_| ForwardedSvidError)?;
        self.verify_client_for_domain(
            actor.trust_domain(),
            leaf,
            intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(seconds)),
        )
        .map_err(|_| ForwardedSvidError)?;
        let peer = PeerIdentity::from_validated_leaf(leaf).map_err(|_| ForwardedSvidError)?;
        if peer.spiffe_id() != actor || peer.pod_uid() != Some(pod) {
            return Err(ForwardedSvidError);
        }
        let cert = webpki::EndEntityCert::try_from(leaf).map_err(|_| ForwardedSvidError)?;
        let key = PublicKey::from_spki_der(cert.subject_public_key_info().as_ref())
            .map_err(|_| ForwardedSvidError)?;
        Ok(ForwardedSvid {
            key,
            thumbprint: *peer.certificate_thumbprint(),
            not_before: peer.not_before(),
            not_after: peer.not_after(),
            peer,
        })
    }
}
