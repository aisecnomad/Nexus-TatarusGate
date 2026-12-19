//! Check a forwarded X.509-SVID against the Token Service's own trust bundle.
//! Possession is established separately by the signature on the exchange.

use rustls::pki_types::{CertificateDer, UnixTime};
use std::time::Duration;
use tatarus_core::{PodUid, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::sig::PublicKey;

use crate::identity::{MAX_CHAIN_CERTIFICATES, MAX_IDENTITY_FILE_BYTES, WorkloadIdentity};
use crate::peer::PeerIdentity;

/// A workload that a forwarded certificate chain names, and that did not connect.
///
/// This is not a [`PeerIdentity`], and the two types are kept apart on purpose. A peer signed a
/// mutual TLS handshake with the key of its certificate, so it proved that it holds the key. An
/// actor is a name that a gateway put in a request body: this crate checked that the chain it
/// sent leads to the local trust anchors and names exactly the workload and pod the exchange was
/// asked about, and nothing more. Whether the actor holds the key is shown by a request-bound
/// proof, checked apart from this value, or not shown at all when the gateway only vouches.
///
/// Because the types differ, a request body cannot turn a caller into a connection peer: a
/// function that asks for a [`PeerIdentity`] does not accept an actor, and the compiler refuses
/// the call.
///
/// ```compile_fail
/// use tatarus_net::{ForwardedActor, PeerIdentity};
///
/// fn wants_a_peer(_: &PeerIdentity) {}
///
/// fn given_an_actor(actor: &ForwardedActor) {
///     wants_a_peer(actor);
/// }
/// ```
///
/// The same imports and calls compile when each function gets its own type, so the failure above
/// is the mismatch and not a missing name.
///
/// ```
/// use tatarus_net::{ForwardedActor, PeerIdentity};
///
/// fn wants_a_peer(_: &PeerIdentity) {}
/// fn wants_an_actor(_: &ForwardedActor) {}
///
/// fn given_a_peer(peer: &PeerIdentity) {
///     wants_a_peer(peer);
/// }
/// fn given_an_actor(actor: &ForwardedActor) {
///     wants_an_actor(actor);
/// }
/// ```
///
/// A value exists only for a chain that [`WorkloadIdentity::verify_forwarded_svid`] accepted. The
/// fields are private and there is no public constructor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedActor {
    spiffe_id: SpiffeId,
    pod_uid: PodUid,
    certificate_thumbprint: Sha256Digest,
    not_before: UnixMillis,
    not_after: UnixMillis,
}

impl ForwardedActor {
    /// The SPIFFE ID the leaf names, which is the one the exchange asked about.
    #[must_use]
    pub fn spiffe_id(&self) -> &SpiffeId {
        &self.spiffe_id
    }

    /// The pod instance the leaf names, which is the one the exchange asked about.
    #[must_use]
    pub fn pod_uid(&self) -> &PodUid {
        &self.pod_uid
    }

    /// SHA-256 over the DER encoding of the leaf, the `x5t#S256` value of RFC 8705.
    #[must_use]
    pub fn certificate_thumbprint(&self) -> &Sha256Digest {
        &self.certificate_thumbprint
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

/// The subject key and the actor after chain and workload checks.
pub struct ForwardedSvid {
    key: PublicKey,
    actor: ForwardedActor,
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
        self.actor.certificate_thumbprint()
    }

    /// The workload the validated leaf names, read with the rules a certificate presented on a
    /// connection is read with. It is a [`ForwardedActor`] and not a [`PeerIdentity`]: the chain
    /// was checked, and no handshake was signed with its key. Possession is the signature on the
    /// exchange, checked separately.
    #[must_use]
    pub fn actor(&self) -> &ForwardedActor {
        &self.actor
    }

    /// First instant of certificate validity.
    #[must_use]
    pub fn not_before(&self) -> UnixMillis {
        self.actor.not_before()
    }

    /// Last instant of certificate validity.
    #[must_use]
    pub fn not_after(&self) -> UnixMillis {
        self.actor.not_after()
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
        // The extraction rules of a connection's certificate read the leaf here too, so that a
        // forwarded chain and a handshake cannot be read as two different workloads. The value
        // is read and dropped: it is never handed out as a `PeerIdentity`.
        let read = PeerIdentity::from_validated_chain(leaf, intermediates)
            .map_err(|_| ForwardedSvidError)?;
        if read.spiffe_id() != actor || read.pod_uid() != Some(pod) {
            return Err(ForwardedSvidError);
        }
        let cert = webpki::EndEntityCert::try_from(leaf).map_err(|_| ForwardedSvidError)?;
        let key = PublicKey::from_spki_der(cert.subject_public_key_info().as_ref())
            .map_err(|_| ForwardedSvidError)?;
        Ok(ForwardedSvid {
            key,
            actor: ForwardedActor {
                spiffe_id: actor.clone(),
                pod_uid: pod.clone(),
                certificate_thumbprint: *read.certificate_thumbprint(),
                not_before: read.not_before(),
                not_after: read.not_after(),
            },
        })
    }
}
