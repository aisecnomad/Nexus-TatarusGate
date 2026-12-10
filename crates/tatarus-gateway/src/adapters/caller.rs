//! Gate 1 caller verification: the client certificate chain Envoy forwards,
//! verified by `tatarus-net` against the gateway's own identity source.
//!
//! [`IdentitySource::verify_forwarded_peer`] applies the checks a mutual-TLS
//! handshake of the gateway's own would: the anchors of the gateway's own
//! trust domain and no federated one, the validity period at the source's
//! clock, the source's certificate deny list
//! ([`IdentitySource::revoked_serials`]), the SPIFFE ID and a pod instance.
//! The trust bundle, the deny list and the clock are the ones the gateway's
//! own TLS listener judges Envoy by.

use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use tatarus_net::{IdentitySource, PeerIdentity};

use crate::ports::CallerVerifier;

/// Verifies forwarded chains against an [`IdentitySource`].
#[derive(Clone)]
pub struct ForwardedChainVerifier {
    source: Arc<IdentitySource>,
}

impl std::fmt::Debug for ForwardedChainVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedChainVerifier")
            .field(
                "trust_domain",
                &self.source.current().spiffe_id().trust_domain(),
            )
            .finish_non_exhaustive()
    }
}

impl ForwardedChainVerifier {
    /// A verifier over `source`: its trust bundle, deny list and clock.
    #[must_use]
    pub const fn new(source: Arc<IdentitySource>) -> Self {
        Self { source }
    }
}

impl CallerVerifier for ForwardedChainVerifier {
    fn verify(&self, chain: &[CertificateDer<'_>]) -> Option<PeerIdentity> {
        self.source.verify_forwarded_peer(chain).ok()
    }
}
