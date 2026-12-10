//! The certificate authorities the client trusts, and its TLS settings.
//!
//! The client trusts the authorities its configuration names and no others.
//! It compiles in no root store and reads none from the host, so which
//! authorities can vouch for a destination is a reviewed line of
//! configuration.

use std::sync::Arc;

use rustls::client::Resumption;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::{ClientConfig, RootCertStore};
use thiserror::Error;

/// The most trust anchors a client is given.
pub const MAX_TRUST_ANCHORS: usize = 1_024;

/// The only application protocol the client offers.
pub(crate) const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Why a set of trust anchors could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TrustError {
    /// The PEM text holds no certificate.
    #[error("the trust anchors hold no certificate")]
    Empty,
    /// The PEM text is malformed.
    #[error("the trust anchors are not well-formed PEM")]
    Pem,
    /// A certificate in the PEM text cannot serve as a trust anchor.
    #[error("certificate {index} of the trust anchors cannot serve as a trust anchor")]
    NotAnAnchor {
        /// Position of the certificate in the PEM text, from zero.
        index: usize,
    },
    /// More than [`MAX_TRUST_ANCHORS`] certificates were given.
    #[error("more than {MAX_TRUST_ANCHORS} trust anchors")]
    TooMany,
    /// The TLS library refused the client settings.
    #[error("the TLS settings were refused: {0}")]
    Settings(String),
}

/// The certificate authorities that may vouch for a destination.
#[derive(Debug, Clone)]
pub struct TrustAnchors {
    roots: RootCertStore,
}

impl TrustAnchors {
    /// Reads every certificate in `pem` as a trust anchor.
    ///
    /// The reading is all or nothing. One certificate that cannot be an
    /// anchor refuses the whole set, so a damaged bundle is found when the
    /// client is built and not when one destination stops verifying.
    ///
    /// # Errors
    /// Returns [`TrustError`] when the text is malformed, empty, too long or
    /// holds a certificate that cannot be a trust anchor.
    pub fn from_pem(pem: &[u8]) -> Result<Self, TrustError> {
        let mut roots = RootCertStore::empty();
        for (index, certificate) in CertificateDer::pem_slice_iter(pem).enumerate() {
            if index >= MAX_TRUST_ANCHORS {
                return Err(TrustError::TooMany);
            }
            let certificate = certificate.map_err(|_| TrustError::Pem)?;
            roots
                .add(certificate)
                .map_err(|_| TrustError::NotAnAnchor { index })?;
        }
        if roots.is_empty() {
            return Err(TrustError::Empty);
        }
        Ok(Self { roots })
    }

    /// How many trust anchors were read.
    #[must_use]
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// Always false: a value of this type holds at least one anchor.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

/// The client's TLS settings: TLS 1.3 only (the workspace compiles in no
/// earlier version), the given trust anchors, no client certificate, and
/// HTTP/1.1 as the only application protocol offered.
pub(crate) fn client_config(anchors: TrustAnchors) -> Result<Arc<ClientConfig>, TrustError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| TrustError::Settings(error.to_string()))?
        .with_root_certificates(anchors.roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    // No session is resumed. A resumed TLS 1.3 handshake does not check the
    // certificate again, so a stored ticket would vouch for the server past
    // the certificate's expiry, and it is state carried from one fetch to
    // the next. Every connection is new in any case.
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}
