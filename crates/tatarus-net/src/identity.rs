//! This workload's own identity: its certificate, its private key and the
//! trust bundle it verifies peers against.
//!
//! A workload certificate lives for one hour, so the identity is replaced many
//! times in the life of a process. [`IdentitySource`] holds the current one,
//! and every TLS handshake reads it afresh. A replacement is accepted only as
//! a whole and only when it is valid; otherwise the previous identity stays in
//! place until it expires, after which the node stops serving (Architecture
//! specification, "Identity and trust", identity rule 7).

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::sign::CertifiedKey;
use tatarus_core::{Clock, PodUid, Sha256Digest, SpiffeId, UnixMillis};
use tokio::sync::watch;
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

use crate::peer::{PeerIdentity, PeerIdentityError};
use crate::tls::provider;
use crate::uds::PeerCredPolicy;
use crate::workload::{WorkloadApiError, connect_and_read, follow};

/// The largest identity file that is read, in bytes. A certificate chain or a
/// trust bundle of this size is already far beyond anything an issuer writes.
pub const MAX_IDENTITY_FILE_BYTES: usize = 1024 * 1024;
/// The most certificates in the chain a workload presents: the leaf and its
/// intermediates.
pub const MAX_CHAIN_CERTIFICATES: usize = 8;
/// The most trust anchors in a bundle.
pub const MAX_BUNDLE_CERTIFICATES: usize = 64;
/// The shortest interval at which [`IdentitySource::spawn_reloader`] polls.
pub const MIN_RELOAD_INTERVAL: Duration = Duration::from_millis(10);
/// How far in the future the start of a replacement certificate's validity
/// period may lie, judged by this source's clock, before
/// [`IdentitySource::reload`] refuses it.
///
/// An X.509-SVID issuer backdates `notBefore`, so a healthy replacement
/// starts in the past and is never near this limit. The allowance is for
/// clocks that disagree by a little, not for a certificate that was issued
/// for later: a replacement that starts an hour from now would be presented
/// to peers that refuse it, in place of an identity that works.
pub const MAX_NOT_BEFORE_SKEW: Duration = Duration::from_secs(60);

/// Which of the three parts of an identity an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityPart {
    /// The certificate chain the workload presents.
    CertificateChain,
    /// The private key of the leaf certificate.
    PrivateKey,
    /// The trust bundle peers are verified against.
    TrustBundle,
}

impl fmt::Display for IdentityPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CertificateChain => "certificate chain",
            Self::PrivateKey => "private key",
            Self::TrustBundle => "trust bundle",
        })
    }
}

/// Why identity material was not accepted.
///
/// No variant carries file contents. A message names the part and, for a
/// file, its path from configuration.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    /// A file could not be opened or read.
    #[error("cannot read the {part} file {path:?}")]
    Read {
        /// Which part the file holds.
        part: IdentityPart,
        /// The path from configuration.
        path: PathBuf,
        /// The operating system's error.
        #[source]
        source: std::io::Error,
    },
    /// A path does not name a regular file.
    #[error("the {part} path {path:?} is not a regular file")]
    NotAFile {
        /// Which part the file holds.
        part: IdentityPart,
        /// The path from configuration.
        path: PathBuf,
    },
    /// The private key file can be read by its group or by everyone.
    #[error(
        "the private key file {path:?} has mode {mode:03o}; group and others must have no access"
    )]
    KeyFilePermissions {
        /// The path from configuration.
        path: PathBuf,
        /// The permission bits that were found.
        mode: u32,
    },
    /// A file that is not the private key can be written by its group or by everyone.
    ///
    /// The certificate chain and the trust bundle are what peers are verified against and what
    /// this workload is taken to be: whoever can replace one of them can add a certificate
    /// authority this process will believe, or make it present another identity.
    #[error(
        "the {part} file {path:?} has mode {mode:03o}; group and others must not be able to write it"
    )]
    FileWritableByOthers {
        /// Which part the file holds.
        part: IdentityPart,
        /// The path from configuration.
        path: PathBuf,
        /// The permission bits that were found.
        mode: u32,
    },
    /// A file is owned by an account that is neither this process's nor root's.
    #[error(
        "the {part} file {path:?} is owned by an account that is neither this process's nor root"
    )]
    FileOwner {
        /// Which part the file holds.
        part: IdentityPart,
        /// The path from configuration.
        path: PathBuf,
    },
    /// A file or a PEM document is larger than [`MAX_IDENTITY_FILE_BYTES`].
    #[error("the {part} is larger than {MAX_IDENTITY_FILE_BYTES} bytes")]
    TooLarge {
        /// Which part is too large.
        part: IdentityPart,
    },
    /// A PEM document is malformed.
    #[error("the {part} is not valid PEM")]
    Pem {
        /// Which part is malformed.
        part: IdentityPart,
    },
    /// An X.509 certificate chain or bundle is malformed DER.
    #[error("the {part} is not valid DER")]
    Der {
        /// Which part is malformed.
        part: IdentityPart,
    },
    /// A PEM document holds no item of the expected kind.
    #[error("the {part} is empty")]
    Empty {
        /// Which part is empty.
        part: IdentityPart,
    },
    /// A PEM document holds more items than the limit for its kind, or more
    /// than one private key.
    #[error("the {part} holds too many items")]
    TooMany {
        /// Which part holds too many items.
        part: IdentityPart,
    },
    /// The private key is not of a supported type.
    #[error("the private key is not a supported RSA, ECDSA or EdDSA key")]
    UnsupportedKey,
    /// The private key does not belong to the leaf certificate, or the two
    /// could not be compared.
    #[error("the private key does not match the leaf certificate")]
    KeyMismatch,
    /// A certificate in the trust bundle is not a usable trust anchor.
    #[error("certificate {index} of the trust bundle is not a usable trust anchor")]
    BadTrustAnchor {
        /// The position of the certificate in the bundle, from zero.
        index: usize,
    },
    /// The leaf certificate is not an X.509-SVID.
    #[error("the leaf certificate is not a workload certificate")]
    NotAWorkloadCertificate(#[source] PeerIdentityError),
    /// The leaf certificate's validity period has already ended, by the
    /// source's clock. An identity that could not be presented is not a
    /// replacement for one that can.
    #[error("the leaf certificate has already expired")]
    Expired,
    /// The leaf certificate's validity period starts further in the future
    /// than [`MAX_NOT_BEFORE_SKEW`] allows, by the source's clock. Peers with
    /// accurate clocks would refuse it, so it is not a replacement for an
    /// identity that works. A later reload accepts it once it is nearly due.
    #[error("the leaf certificate is not valid yet")]
    NotYetValid,
    /// A Workload API update changed the instance bound to the identity.
    #[error("the Workload API changed the identity's pod UID")]
    PodUidChanged,
    /// The source was built from an identity in memory and has no files to
    /// read again.
    #[error("this identity source is not backed by files")]
    NotFileBacked,
    /// The reloaded certificate names a different workload from the pin.
    #[error("the reloaded certificate changes the pinned SPIFFE identity")]
    SpiffeIdChanged,
    /// Paired roles must retain different workloads and keys in one trust domain.
    /// An unavailable separation guard also refuses replacement.
    #[error("paired identities require distinct workloads and public keys in one trust domain")]
    IdentitySeparation,
}

/// Where the three parts of an identity are on disk, as PEM files.
///
/// Each file must be owned by the account that runs the process, or by root, and not be writable
/// by group or others; the private key must also be closed to group and others for reading. The
/// checks are made on the file that is opened, so a path that is a link is followed and the file
/// it leads to is what is checked: a mounted secret volume is made of such links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityPaths {
    /// The certificate chain: the leaf first, then any intermediates.
    pub certificate_chain: PathBuf,
    /// The private key of the leaf. Group and others must have no access.
    pub private_key: PathBuf,
    /// The trust bundle: the certificate authorities peers are verified
    /// against.
    pub trust_bundle: PathBuf,
}

struct DomainTrust {
    roots: Arc<RootCertStore>,
    client_verifier: Arc<dyn ClientCertVerifier>,
    anchors: Vec<CertificateDer<'static>>,
    windows: Vec<(UnixMillis, UnixMillis)>,
}

fn unknown_issuer() -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
}

fn anchor_valid_at(not_before: UnixMillis, not_after: UnixMillis, now: UnixMillis) -> bool {
    not_before <= now && now <= not_after
}

fn all_anchors_valid_at(windows: &[(UnixMillis, UnixMillis)], now: UnixMillis) -> bool {
    !windows.is_empty()
        && windows
            .iter()
            .all(|&(not_before, not_after)| anchor_valid_at(not_before, not_after, now))
}

fn roots_from_valid_anchors(
    anchors: &[CertificateDer<'static>],
    windows: &[(UnixMillis, UnixMillis)],
    now: UnixMillis,
) -> Result<RootCertStore, rustls::Error> {
    let mut roots = RootCertStore::empty();
    let mut added = 0_usize;
    for (anchor, &(not_before, not_after)) in anchors.iter().zip(windows) {
        if !anchor_valid_at(not_before, not_after, now) {
            continue;
        }
        roots.add(anchor.clone()).map_err(|_| unknown_issuer())?;
        added = added.saturating_add(1);
    }
    if added == 0 {
        return Err(unknown_issuer());
    }
    Ok(roots)
}

fn client_verifier_from_roots(
    roots: RootCertStore,
) -> Result<Arc<dyn ClientCertVerifier>, rustls::Error> {
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|_| unknown_issuer())
}

fn millis_from_unix_time(now: UnixTime) -> Option<UnixMillis> {
    i64::try_from(now.as_secs()).ok().map(UnixMillis::from_secs)
}

/// One generation of this workload's identity.
///
/// A value exists only when the certificate chain parsed, the private key
/// matches the leaf, the leaf is a well-formed X.509-SVID and the trust bundle
/// holds at least one usable anchor.
pub struct WorkloadIdentity {
    certified_key: Arc<CertifiedKey>,
    roots: Arc<RootCertStore>,
    client_chain_verifier: Arc<dyn ClientCertVerifier>,
    domain_verifiers: Option<std::collections::BTreeMap<String, DomainTrust>>,
    bundle: Vec<CertificateDer<'static>>,
    bundle_digest: Sha256Digest,
    /// `(notBefore, notAfter)` of each entry in `bundle`, in the same order.
    anchor_windows: Vec<(UnixMillis, UnixMillis)>,
    own: PeerIdentity,
}

impl WorkloadIdentity {
    /// Parses an identity from three PEM documents.
    ///
    /// The private key is used for signing only and is never returned. The
    /// decoded copy made here is wiped before this function returns; the
    /// caller remains responsible for its own buffer.
    ///
    /// The bundle is the anchors of this workload's own trust domain, which
    /// is what the Workload API and a SPIFFE bundle file deliver. When every
    /// anchor carries a `spiffe://` URI name the bundle is partitioned by
    /// those names and each domain is verified against its own anchors;
    /// otherwise the anchors vouch for the own trust domain and for no other.
    /// Either way an authority of one domain cannot issue an identity in
    /// another. Anchors for federated domains are given by domain through
    /// [`WorkloadIdentity::from_federated_pem`].
    ///
    /// # Errors
    /// Returns [`IdentityError`] when a document is not valid PEM, is empty
    /// or too large, the key does not match the leaf certificate, the leaf is
    /// not a workload certificate, or the bundle has no usable anchor.
    pub fn from_pem(cert_chain: &[u8], key: &[u8], bundle: &[u8]) -> Result<Self, IdentityError> {
        let chain = certificates(
            cert_chain,
            IdentityPart::CertificateChain,
            MAX_CHAIN_CERTIFICATES,
        )?;
        let bundle = certificates(bundle, IdentityPart::TrustBundle, MAX_BUNDLE_CERTIFICATES)?;
        let signing_key = signing_key(key)?;
        Self::from_parts(chain, signing_key, bundle, None)
    }

    /// Parses an identity whose trust anchors are strictly partitioned by
    /// [`tatarus_core::TrustDomain`] (`TG-AUD-007`), preventing a federated CA
    /// for one trust domain from minting accepted SVIDs claiming another trust
    /// domain.
    ///
    /// # Errors
    /// Returns [`IdentityError`] when any PEM document is malformed, empty, or
    /// exceeds limits, the private key mismatches the leaf, or any domain
    /// bundle has no usable trust anchor.
    pub fn from_federated_pem(
        cert_chain: &[u8],
        key: &[u8],
        domain_bundles: &std::collections::BTreeMap<tatarus_core::TrustDomain, Vec<u8>>,
    ) -> Result<Self, IdentityError> {
        if domain_bundles.is_empty() {
            return Err(IdentityError::Empty {
                part: IdentityPart::TrustBundle,
            });
        }
        let chain = certificates(
            cert_chain,
            IdentityPart::CertificateChain,
            MAX_CHAIN_CERTIFICATES,
        )?;
        let signing_key = signing_key(key)?;
        let mut all_anchors = Vec::new();
        let mut partitioned = std::collections::BTreeMap::new();
        for (domain, pem) in domain_bundles {
            let anchors = certificates(pem, IdentityPart::TrustBundle, MAX_BUNDLE_CERTIFICATES)?;
            if all_anchors.len().saturating_add(anchors.len()) > MAX_BUNDLE_CERTIFICATES {
                return Err(IdentityError::TooMany {
                    part: IdentityPart::TrustBundle,
                });
            }
            all_anchors.extend(anchors.iter().cloned());
            partitioned.insert(domain.as_str().to_owned(), anchors);
        }
        Self::from_parts(chain, signing_key, all_anchors, Some(partitioned))
    }

    pub(crate) fn from_spiffe_der(
        chain: &[u8],
        pkcs8: &[u8],
        bundle: &[u8],
    ) -> Result<Self, IdentityError> {
        let chain = der_certificates(
            chain,
            IdentityPart::CertificateChain,
            MAX_CHAIN_CERTIFICATES,
        )?;
        let bundle = der_certificates(bundle, IdentityPart::TrustBundle, MAX_BUNDLE_CERTIFICATES)?;
        let part = IdentityPart::PrivateKey;
        if pkcs8.len() > MAX_IDENTITY_FILE_BYTES {
            return Err(IdentityError::TooLarge { part });
        }
        let key = PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8));
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
            .map_err(|_| IdentityError::UnsupportedKey)?;
        Self::from_parts(chain, signing_key, bundle, None)
    }

    fn from_parts(
        chain: Vec<CertificateDer<'static>>,
        signing_key: Arc<dyn rustls::sign::SigningKey>,
        bundle: Vec<CertificateDer<'static>>,
        explicit_domains: Option<std::collections::BTreeMap<String, Vec<CertificateDer<'static>>>>,
    ) -> Result<Self, IdentityError> {
        let certified_key = CertifiedKey::new(chain, signing_key);
        // `keys_match` compares the public key of the leaf with the public
        // key derived from the private key. Any failure, including "could not
        // compare", is a refusal: an identity whose key is unproven would
        // only fail later, in every handshake.
        certified_key
            .keys_match()
            .map_err(|_| IdentityError::KeyMismatch)?;
        let (leaf, intermediates) =
            certified_key
                .cert
                .split_first()
                .ok_or(IdentityError::Empty {
                    part: IdentityPart::CertificateChain,
                })?;
        // The leaf and its intermediates are this workload's own chain, read
        // from its own configuration, so its contents are trusted here without
        // a chain check. Peers validate the chain when it is presented to them.
        // Passing the intermediates ensures an intermediate expiring earlier
        // than the leaf bounds `own.not_after()` (`N3`).
        let own = PeerIdentity::from_validated_chain(leaf, intermediates)
            .map_err(IdentityError::NotAWorkloadCertificate)?;

        let mut roots = RootCertStore::empty();
        let mut anchor_windows = Vec::with_capacity(bundle.len());
        for (index, anchor) in bundle.iter().enumerate() {
            roots
                .add(anchor.clone())
                .map_err(|_| IdentityError::BadTrustAnchor { index })?;
            let window = crate::x509::validity_window(anchor.as_ref())
                .map_err(|_| IdentityError::BadTrustAnchor { index })?;
            anchor_windows.push(window);
        }
        let roots = Arc::new(roots);
        // rustls' own verifier does the chain validation of client
        // certificates. It is built here, once per generation, because it is
        // tied to the bundle. Client authentication is mandatory: only
        // `allow_unauthenticated` would relax that, and it is not called.
        let client_chain_verifier =
            WebPkiClientVerifier::builder_with_provider(roots.clone(), provider())
                .build()
                .map_err(|_| IdentityError::Empty {
                    part: IdentityPart::TrustBundle,
                })?;

        let partitioned_map = match explicit_domains {
            Some(map) => Some(map),
            None => infer_spiffe_uri_anchor_domains(&bundle),
        };

        let (domain_verifiers, bundle_digest) = if let Some(ref map) = partitioned_map {
            let mut built = std::collections::BTreeMap::new();
            for (domain, anchors) in map {
                let mut dom_roots = RootCertStore::empty();
                let mut windows = Vec::with_capacity(anchors.len());
                for (index, anchor) in anchors.iter().enumerate() {
                    dom_roots
                        .add(anchor.clone())
                        .map_err(|_| IdentityError::BadTrustAnchor { index })?;
                    let window = crate::x509::validity_window(anchor.as_ref())
                        .map_err(|_| IdentityError::BadTrustAnchor { index })?;
                    windows.push(window);
                }
                let stored_anchors = anchors.clone();
                let dom_roots = Arc::new(dom_roots);
                let dom_verifier =
                    WebPkiClientVerifier::builder_with_provider(dom_roots.clone(), provider())
                        .build()
                        .map_err(|_| IdentityError::Empty {
                            part: IdentityPart::TrustBundle,
                        })?;
                built.insert(
                    domain.clone(),
                    DomainTrust {
                        roots: dom_roots,
                        client_verifier: dom_verifier,
                        anchors: stored_anchors,
                        windows,
                    },
                );
            }
            (Some(built), digest_of_partitioned_bundle(map))
        } else {
            (None, digest_of_bundle(&bundle))
        };

        Ok(Self {
            certified_key: Arc::new(certified_key),
            roots,
            client_chain_verifier,
            domain_verifiers,
            bundle,
            bundle_digest,
            anchor_windows,
            own,
        })
    }

    /// Reads and parses an identity from three PEM files.
    ///
    /// # Errors
    /// Returns [`IdentityError::KeyFilePermissions`] when the private key
    /// file is accessible to its group or to others,
    /// [`IdentityError::FileWritableByOthers`] when another file can be written
    /// by them, [`IdentityError::FileOwner`] when a file belongs to an account
    /// that is neither this process's nor root's, and otherwise as
    /// [`WorkloadIdentity::from_pem`] or for a file that cannot be read.
    pub fn from_files(paths: &IdentityPaths) -> Result<Self, IdentityError> {
        let chain = read_bounded(&paths.certificate_chain, IdentityPart::CertificateChain)?;
        let bundle = read_bounded(&paths.trust_bundle, IdentityPart::TrustBundle)?;
        let key = read_bounded(&paths.private_key, IdentityPart::PrivateKey)?;
        Self::from_pem(&chain, &key, &bundle)
    }

    /// The SPIFFE ID in this workload's own certificate.
    #[must_use]
    pub fn spiffe_id(&self) -> &SpiffeId {
        self.own.spiffe_id()
    }

    /// The pod instance in this workload's own certificate, if it names one.
    #[must_use]
    pub fn pod_uid(&self) -> Option<&PodUid> {
        self.own.pod_uid()
    }

    /// SHA-256 over this workload's own leaf certificate: the value a
    /// certificate-bound token issued to this workload is bound to.
    #[must_use]
    pub fn certificate_thumbprint(&self) -> &Sha256Digest {
        self.own.certificate_thumbprint()
    }

    // The signing key's canonical SPKI, already matched against the leaf by
    // `keys_match`, identifies key material independently of certificate names,
    // serials and validity. An unavailable public key never proves separation.
    fn public_key_digest(&self) -> Result<Sha256Digest, IdentityError> {
        let public = self
            .certified_key
            .key
            .public_key()
            .ok_or(IdentityError::IdentitySeparation)?;
        Ok(tatarus_crypto::sha256(public.as_ref()))
    }

    /// When this workload's own certificate becomes valid.
    #[must_use]
    pub fn not_before(&self) -> UnixMillis {
        self.own.not_before()
    }

    /// When this workload's own certificate expires.
    #[must_use]
    pub fn not_after(&self) -> UnixMillis {
        self.own.not_after()
    }

    /// A digest of the trust anchors of this generation, independent of their
    /// order in the bundle file.
    ///
    /// A connection is verified against one trust bundle. A caller that keeps
    /// connections open compares this value at the time of the handshake with
    /// the current one, and retires the connection when they differ: an
    /// anchor that was removed from the bundle must stop vouching for the
    /// peers it vouched for.
    pub(crate) fn trust_bundle_digest(&self) -> &Sha256Digest {
        &self.bundle_digest
    }

    /// Earliest `notAfter` among trust anchors in this bundle that have not yet
    /// expired at `now` (`N3`), or the latest `notAfter` if all anchors have
    /// already expired so callers still detect expiration and re-verify.
    pub(crate) fn next_anchor_not_after(&self, now: UnixMillis) -> Option<UnixMillis> {
        self.anchor_windows
            .iter()
            .map(|&(_, not_after)| not_after)
            .filter(|&not_after| not_after >= now)
            .min()
            .or_else(|| {
                self.anchor_windows
                    .iter()
                    .map(|&(_, not_after)| not_after)
                    .max()
            })
    }

    /// Trust anchors whose validity window still covers `now`. webpki does not
    /// check a trust anchor's own validity, so an expired CA must be left out
    /// of the store or it would keep vouching for chains it signed (`N3`).
    pub(crate) fn roots_valid_at(&self, now: UnixMillis) -> Result<RootCertStore, rustls::Error> {
        if all_anchors_valid_at(&self.anchor_windows, now) {
            return Ok((*self.roots).clone());
        }
        roots_from_valid_anchors(&self.bundle, &self.anchor_windows, now)
    }

    /// Whether the unpartitioned bundle vouches for `trust_domain`.
    ///
    /// A bundle whose anchors carry no SPIFFE URI name cannot be partitioned
    /// by domain, so it is taken for what the Workload API and a SPIFFE
    /// bundle file deliver: the anchors of this workload's own trust domain.
    /// It vouches for no other. Letting it vouch for every allowed domain
    /// would be the flaw `TG-AUD-007` describes, kept for exactly the
    /// bundles that cannot be told apart; a federated domain needs anchors
    /// of its own, given by domain through
    /// [`WorkloadIdentity::from_federated_pem`].
    fn flat_bundle_covers(&self, trust_domain: &str) -> bool {
        self.own.spiffe_id().trust_domain() == trust_domain
    }

    /// Domain roots whose anchors are still inside their validity window.
    pub(crate) fn roots_for_domain_valid_at(
        &self,
        trust_domain: &str,
        now: UnixMillis,
    ) -> Result<RootCertStore, rustls::Error> {
        match &self.domain_verifiers {
            Some(map) => {
                let dt = map.get(trust_domain).ok_or_else(unknown_issuer)?;
                if all_anchors_valid_at(&dt.windows, now) {
                    return Ok((*dt.roots).clone());
                }
                roots_from_valid_anchors(&dt.anchors, &dt.windows, now)
            }
            None if self.flat_bundle_covers(trust_domain) => self.roots_valid_at(now),
            None => Err(unknown_issuer()),
        }
    }

    /// Verifies a client chain against anchors that are still valid at `now`.
    pub(crate) fn verify_client_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let now_ms = millis_from_unix_time(now).ok_or_else(unknown_issuer)?;
        if all_anchors_valid_at(&self.anchor_windows, now_ms) {
            return self
                .client_chain_verifier
                .verify_client_cert(end_entity, intermediates, now);
        }
        let roots = roots_from_valid_anchors(&self.bundle, &self.anchor_windows, now_ms)?;
        client_verifier_from_roots(roots)?.verify_client_cert(end_entity, intermediates, now)
    }

    pub(crate) fn verify_client_for_domain(
        &self,
        trust_domain: &str,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let now_ms = millis_from_unix_time(now).ok_or_else(unknown_issuer)?;
        match &self.domain_verifiers {
            Some(map) => {
                let dt = map.get(trust_domain).ok_or_else(unknown_issuer)?;
                if all_anchors_valid_at(&dt.windows, now_ms) {
                    return dt
                        .client_verifier
                        .verify_client_cert(end_entity, intermediates, now);
                }
                let roots = roots_from_valid_anchors(&dt.anchors, &dt.windows, now_ms)?;
                client_verifier_from_roots(roots)?.verify_client_cert(
                    end_entity,
                    intermediates,
                    now,
                )
            }
            None if self.flat_bundle_covers(trust_domain) => {
                self.verify_client_chain(end_entity, intermediates, now)
            }
            None => Err(unknown_issuer()),
        }
    }

    /// Whether the public parts are the same as `other`'s: the certificate
    /// chain and the trust bundle.
    fn same_public_material(
        &self,
        chain: &[CertificateDer<'_>],
        bundle: &[CertificateDer<'_>],
    ) -> bool {
        self.certified_key.cert.as_slice() == chain && self.bundle.as_slice() == bundle
    }
}

/// Automatically partitions a flat CA bundle by trust domain whenever every
/// anchor in the bundle carries an explicit `spiffe://<trust_domain>` URI SAN
/// (per SPIFFE X.509-SVID §4.2 root CA profile, `TG-AUD-007`).
fn infer_spiffe_uri_anchor_domains(
    bundle: &[CertificateDer<'static>],
) -> Option<std::collections::BTreeMap<String, Vec<CertificateDer<'static>>>> {
    let mut by_domain: std::collections::BTreeMap<String, Vec<CertificateDer<'static>>> =
        std::collections::BTreeMap::new();
    for anchor in bundle {
        let facts = crate::x509::leaf_facts(anchor.as_ref()).ok()?;
        let [raw_uri] = facts.uri_names.as_slice() else {
            return None;
        };
        let uri = std::str::from_utf8(raw_uri).ok()?;
        let rest = uri.strip_prefix("spiffe://")?;
        let raw_domain = rest.split('/').next()?;
        let td = tatarus_core::TrustDomain::parse(raw_domain).ok()?;
        by_domain
            .entry(td.as_str().to_owned())
            .or_default()
            .push(anchor.clone());
    }
    if by_domain.is_empty() {
        None
    } else {
        Some(by_domain)
    }
}

fn digest_of_partitioned_bundle(
    map: &std::collections::BTreeMap<String, Vec<CertificateDer<'static>>>,
) -> Sha256Digest {
    let mut framing = Vec::new();
    framing.extend_from_slice(b"tatarusgate.partitioned-bundle.v1\0");
    for (domain, anchors) in map {
        let dom_len = u32::try_from(domain.len()).unwrap_or(u32::MAX);
        framing.extend_from_slice(&dom_len.to_be_bytes());
        framing.extend_from_slice(domain.as_bytes());
        let sub_digest = digest_of_bundle(anchors);
        framing.extend_from_slice(sub_digest.as_bytes());
    }
    tatarus_crypto::sha256(&framing)
}

fn der_certificates(
    der: &[u8],
    part: IdentityPart,
    max_certificates: usize,
) -> Result<Vec<CertificateDer<'static>>, IdentityError> {
    if der.len() > MAX_IDENTITY_FILE_BYTES {
        return Err(IdentityError::TooLarge { part });
    }
    let mut remaining = der;
    let mut certificates = Vec::new();
    while !remaining.is_empty() {
        if certificates.len() == max_certificates {
            return Err(IdentityError::TooMany { part });
        }
        let (certificate, rest) =
            crate::x509::take_der_sequence(remaining).map_err(|_| IdentityError::Der { part })?;
        certificates.push(CertificateDer::from(certificate.to_vec()));
        remaining = rest;
    }
    if certificates.is_empty() {
        return Err(IdentityError::Empty { part });
    }
    Ok(certificates)
}

impl fmt::Debug for WorkloadIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkloadIdentity")
            .field("spiffe_id", self.own.spiffe_id())
            .field("pod_uid", &self.own.pod_uid())
            .field("certificate_thumbprint", self.own.certificate_thumbprint())
            .field("not_after", &self.own.not_after())
            .field("chain_certificates", &self.certified_key.cert.len())
            .field("trust_anchors", &self.bundle.len())
            .field("private_key", &"[redacted]")
            .finish()
    }
}

#[derive(Clone, Copy)]
enum IdentityRole {
    First,
    Second,
}

struct Separation {
    keys: Arc<Mutex<(Sha256Digest, Sha256Digest)>>,
    role: IdentityRole,
}

/// Holds the current [`WorkloadIdentity`] and replaces it on reload.
///
/// The TLS configurations built by this crate keep a reference to the source
/// and read the current identity at every handshake, so a reload takes effect
/// on the next connection without a restart.
pub struct IdentitySource {
    current: watch::Sender<Arc<WorkloadIdentity>>,
    paths: Option<IdentityPaths>,
    clock: Arc<dyn Clock>,
    pin: Option<SpiffeId>,
    separation: Option<Separation>,
    withdrawn: AtomicBool,
    workload_task: OnceLock<AbortHandle>,
    expiry_reports: ExpiryReports,
}

/// The most often an expired certificate of this workload is reported at
/// error level.
const EXPIRY_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// Counts the times this workload declined to present its own certificate
/// because it has expired, and says when a report of them is due: at most
/// once in [`EXPIRY_REPORT_INTERVAL`].
///
/// A listener asks for the certificate for every connection it accepts, before
/// it reads a byte, and a client for every request. One error for each would
/// let anyone who can reach the port of a node whose rotation lapsed write to
/// its log at the rate of their network connection, which is the state in
/// which an operator most needs that log. The first refusal is reported at
/// once, the detail of each is logged at debug level, and the totals are
/// never lost.
struct ExpiryReports {
    epoch: Instant,
    /// When the next report is due, in milliseconds after `epoch`.
    next_report: AtomicU64,
    /// The refusals since the last report.
    refused: AtomicU64,
}

impl ExpiryReports {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            next_report: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        }
    }

    /// Counts one refusal. Returns the refusals since the last report when a
    /// report is due, and the caller then writes it.
    fn note(&self) -> Option<u64> {
        self.note_at(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    /// As [`ExpiryReports::note`], at `now` milliseconds after the start.
    fn note_at(&self, now: u64) -> Option<u64> {
        self.refused.fetch_add(1, Ordering::Relaxed);
        let due = self.next_report.load(Ordering::Relaxed);
        if now < due {
            return None;
        }
        let interval = u64::try_from(EXPIRY_REPORT_INTERVAL.as_millis()).unwrap_or(u64::MAX);
        // Whoever moves the due time reports; the others have nothing to do.
        self.next_report
            .compare_exchange(
                due,
                now.saturating_add(interval),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .ok()?;
        Some(self.refused.swap(0, Ordering::Relaxed))
    }

    /// Clears the counter and rate-limit deadline after a valid identity is
    /// installed so prior-episode refusals are neither lost nor rolled into a
    /// future expiry episode.
    fn drain_on_renewal(&self) -> u64 {
        self.next_report.store(0, Ordering::Relaxed);
        self.refused.swap(0, Ordering::Relaxed)
    }
}

impl IdentitySource {
    /// A source that holds one identity and has no files to reload from.
    /// For tests, and for a caller that fetches identities some other way and
    /// builds a new source for each.
    #[must_use]
    pub fn fixed(identity: WorkloadIdentity, clock: Arc<dyn Clock>) -> Arc<Self> {
        let (current, _) = watch::channel(Arc::new(identity));
        Arc::new(Self {
            current,
            paths: None,
            clock,
            pin: None,
            separation: None,
            withdrawn: AtomicBool::new(false),
            workload_task: OnceLock::new(),
            expiry_reports: ExpiryReports::new(),
        })
    }

    /// Loads the identity from files and remembers the paths for reloading.
    ///
    /// `clock` is the time every certificate is judged against: this
    /// workload's own, before it is presented, and each peer's, when it is
    /// verified.
    ///
    /// # Errors
    /// As [`WorkloadIdentity::from_files`]. A node that cannot load its
    /// identity at start-up must exit.
    pub fn from_files(
        paths: IdentityPaths,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>, IdentityError> {
        Self::load_files(paths, clock, false)
    }

    /// Load the identity and keep its exact SPIFFE ID across file rotations.
    ///
    /// A service can use its initial certificate to verify an identity-scoped
    /// deployment policy, then replace certificate material for that same ID.
    ///
    /// # Errors
    /// Fails for an invalid or expired identity, or one not yet usable.
    pub fn from_files_pinned(
        paths: IdentityPaths,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>, IdentityError> {
        Self::load_files(paths, clock, true)
    }

    /// Load two file-backed roles with distinct SPIFFE IDs and public keys in
    /// one trust domain. Both SPIFFE IDs remain pinned across rotations.
    ///
    /// Every reload compares the replacement signing key against the other
    /// installed role and publishes it under one shared lock, including
    /// simultaneous automatic and explicit reloads. Certificate reissuance
    /// with another name does not make the same key distinct. This protects
    /// installed generations; it does not retain historical key roles across
    /// rotation or restart. Operators must issue fresh keys and protect custody.
    ///
    /// # Errors
    /// Refuses invalid or unusable files, the same workload or key, different
    /// trust domains, or a key whose public material cannot be compared.
    pub fn from_files_separated(
        first_paths: IdentityPaths,
        second_paths: IdentityPaths,
        clock: Arc<dyn Clock>,
    ) -> Result<(Arc<Self>, Arc<Self>), IdentityError> {
        let first = WorkloadIdentity::from_files(&first_paths)?;
        let second = WorkloadIdentity::from_files(&second_paths)?;
        for identity in [&first, &second] {
            ensure_not_expired(identity, clock.as_ref())?;
            ensure_started(identity, clock.as_ref())?;
        }
        let keys = (first.public_key_digest()?, second.public_key_digest()?);
        if first.spiffe_id() == second.spiffe_id()
            || first.spiffe_id().trust_domain() != second.spiffe_id().trust_domain()
            || keys.0 == keys.1
        {
            return Err(IdentityError::IdentitySeparation);
        }
        let keys = Arc::new(Mutex::new(keys));
        Ok((
            Self::file_source(
                first_paths,
                first,
                clock.clone(),
                true,
                Some(Separation {
                    keys: keys.clone(),
                    role: IdentityRole::First,
                }),
            ),
            Self::file_source(
                second_paths,
                second,
                clock,
                true,
                Some(Separation {
                    keys,
                    role: IdentityRole::Second,
                }),
            ),
        ))
    }

    fn load_files(
        paths: IdentityPaths,
        clock: Arc<dyn Clock>,
        pin_current: bool,
    ) -> Result<Arc<Self>, IdentityError> {
        let identity = WorkloadIdentity::from_files(&paths)?;
        ensure_not_expired(&identity, clock.as_ref())?;
        if pin_current {
            ensure_started(&identity, clock.as_ref())?;
        }
        Ok(Self::file_source(paths, identity, clock, pin_current, None))
    }

    fn file_source(
        paths: IdentityPaths,
        identity: WorkloadIdentity,
        clock: Arc<dyn Clock>,
        pin_current: bool,
        separation: Option<Separation>,
    ) -> Arc<Self> {
        let pin = pin_current.then(|| identity.spiffe_id().clone());
        let (current, _) = watch::channel(Arc::new(identity));
        Arc::new(Self {
            current,
            paths: Some(paths),
            clock,
            pin,
            separation,
            withdrawn: AtomicBool::new(false),
            workload_task: OnceLock::new(),
            expiry_reports: ExpiryReports::new(),
        })
    }

    /// Obtain an X.509-SVID from a mounted SPIFFE Unix socket before serving,
    /// enforcing a default `SO_PEERCRED` policy matching the current process's
    /// UID (`AG-AUD-052`). When `spire-agent` runs under a separate UID, call
    /// [`Self::from_workload_api_with_peer_policy`] with that explicit policy.
    ///
    /// # Errors
    /// Fails if the peer violates `SO_PEERCRED` or cannot supply a currently
    /// valid credential with the requested SPIFFE identity by the startup timeout.
    pub async fn from_workload_api(
        socket: PathBuf,
        expected: SpiffeId,
        clock: Arc<dyn Clock>,
        startup_timeout: Duration,
    ) -> Result<Arc<Self>, WorkloadApiError> {
        let policy =
            PeerCredPolicy::current_process().map_err(|_| WorkloadApiError::PeerCredentials)?;
        Self::from_workload_api_with_peer_policy(
            socket,
            expected,
            clock,
            startup_timeout,
            Some(policy),
        )
        .await
    }

    /// Obtain an X.509-SVID from a mounted SPIFFE Unix socket before serving,
    /// enforcing an optional Unix `SO_PEERCRED` peer-credential policy.
    ///
    /// # Errors
    /// Fails if the agent violates `peer_policy` or cannot supply a currently
    /// valid credential with the requested SPIFFE identity by the startup
    /// timeout.
    pub async fn from_workload_api_with_peer_policy(
        socket: PathBuf,
        expected: SpiffeId,
        clock: Arc<dyn Clock>,
        startup_timeout: Duration,
        peer_policy: Option<PeerCredPolicy>,
    ) -> Result<Arc<Self>, WorkloadApiError> {
        let (stream, identity) =
            connect_and_read(&socket, &expected, startup_timeout, peer_policy).await?;
        validate_workload_time(&identity, clock.as_ref())?;
        let source = Self::fixed(identity, clock);
        let task = tokio::spawn(follow(
            Arc::downgrade(&source),
            socket,
            expected,
            stream,
            peer_policy,
        ));
        if let Err(handle) = source.workload_task.set(task.abort_handle()) {
            handle.abort();
            return Err(WorkloadApiError::Unavailable);
        }
        Ok(source)
    }

    pub(crate) fn replace_workload(&self, identity: WorkloadIdentity) -> Result<(), IdentityError> {
        validate_workload_time(&identity, self.clock.as_ref())?;
        if self.current().pod_uid() != identity.pod_uid() {
            return Err(IdentityError::PodUidChanged);
        }
        self.publish(Arc::new(identity))?;
        self.withdrawn.store(false, Ordering::Release);
        Ok(())
    }

    fn publish(&self, identity: Arc<WorkloadIdentity>) -> Result<(), IdentityError> {
        if self
            .pin
            .as_ref()
            .is_some_and(|pin| identity.spiffe_id() != pin)
        {
            return Err(IdentityError::SpiffeIdChanged);
        }
        if let Some(separation) = &self.separation {
            let key = identity.public_key_digest()?;
            let mut keys = separation
                .keys
                .lock()
                .map_err(|_| IdentityError::IdentitySeparation)?;
            let other = match separation.role {
                IdentityRole::First => keys.1,
                IdentityRole::Second => keys.0,
            };
            if other == key {
                return Err(IdentityError::IdentitySeparation);
            }
            // The comparison, guard update and installed generation form one
            // critical section shared by both roles. Poisoning fails closed.
            match separation.role {
                IdentityRole::First => keys.0 = key,
                IdentityRole::Second => keys.1 = key,
            }
            self.current.send_replace(identity);
        } else {
            self.current.send_replace(identity);
        }
        let prior_refusals = self.expiry_reports.drain_on_renewal();
        if prior_refusals > 0 {
            tracing::info!(
                refusals = prior_refusals,
                "workload identity renewed after expired-certificate refusals"
            );
        }
        Ok(())
    }

    pub(crate) fn withdraw_workload(&self) {
        self.withdrawn.store(true, Ordering::Release);
    }

    pub(crate) fn is_withdrawn(&self) -> bool {
        self.withdrawn.load(Ordering::Acquire)
    }

    /// The last installed identity. The TLS transport also checks whether
    /// the Workload API has withdrawn the identity before serving requests.
    #[must_use]
    pub fn current(&self) -> Arc<WorkloadIdentity> {
        self.current.borrow().clone()
    }

    /// A receiver that is notified each time the identity is replaced.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<Arc<WorkloadIdentity>> {
        self.current.subscribe()
    }

    /// Whether an established transport may still use this exact local identity generation.
    /// This consults the same presentation decision as a new TLS handshake. A transport
    /// also checks its peer and its protocol-specific time bounds before accepting work.
    #[must_use]
    pub fn is_presentable_generation(&self, established: &WorkloadIdentity) -> bool {
        std::ptr::eq(established, self.current().as_ref())
            && self
                .presentable()
                .is_some_and(|key| Arc::ptr_eq(&key, &established.certified_key))
    }

    /// The clock certificates are judged against.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// The current certificate and key, unless the certificate has expired.
    ///
    /// An expired certificate is never presented. A peer would refuse it
    /// anyway; declining here makes "a node whose rotation lapses stops
    /// serving" a property of this node and not of its peers' diligence.
    ///
    /// The refusal is reported at error level at most once in
    /// [`EXPIRY_REPORT_INTERVAL`], with the number of refusals it stands for,
    /// and each one at debug level.
    pub(crate) fn presentable(&self) -> Option<Arc<CertifiedKey>> {
        if self.is_withdrawn() {
            return None;
        }
        let identity = self.current();
        if identity.own.is_expired_at(self.clock.now()) {
            tracing::debug!(
                spiffe_id = %identity.spiffe_id(),
                not_after = identity.not_after().as_millis(),
                "own workload certificate has expired; refusing to present it"
            );
            // Every accepted connection and every outgoing request comes
            // here, so the error is written at a bounded rate and carries
            // the count of what it stands for.
            if let Some(refusals) = self.expiry_reports.note() {
                tracing::error!(
                    spiffe_id = %identity.spiffe_id(),
                    not_after = identity.not_after().as_millis(),
                    refusals,
                    "own workload certificate has expired; refusing to present it"
                );
            }
            return None;
        }
        Some(identity.certified_key.clone())
    }

    /// Reads the files again and replaces the identity.
    ///
    /// The replacement happens only when all three files parse, the key
    /// matches the certificate, the bundle is usable and the certificate is
    /// valid now: not expired, and not starting more than
    /// [`MAX_NOT_BEFORE_SKEW`] in the future. On any error the previous
    /// identity stays in use and the error is returned. Blocking file I/O:
    /// call it from a blocking context.
    ///
    /// The "not yet valid" refusal does not touch a certificate whose
    /// `notBefore` is in the past, which is what SPIRE and every other
    /// issuer that backdates produce. It exists for the opposite fault: a
    /// replacement issued for a later time (or by a clock that is far ahead)
    /// would otherwise replace a working identity with one that every peer
    /// refuses until it begins. The reloader tries again at its next poll, so
    /// such a replacement is installed as soon as it is within the allowance.
    ///
    /// # Errors
    /// Returns [`IdentityError::NotFileBacked`] for a source built with
    /// [`IdentitySource::fixed`], [`IdentityError::NotYetValid`] for a
    /// replacement that starts too late, and otherwise as
    /// [`WorkloadIdentity::from_files`].
    pub fn reload(&self) -> Result<(), IdentityError> {
        let paths = self.paths.as_ref().ok_or(IdentityError::NotFileBacked)?;
        let identity = WorkloadIdentity::from_files(paths)?;
        if let Some(pin) = self.pin.as_ref() {
            if identity.spiffe_id() != pin {
                return Err(IdentityError::SpiffeIdChanged);
            }
            if self.current().pod_uid() != identity.pod_uid() {
                return Err(IdentityError::PodUidChanged);
            }
        }
        // Checked here and not in `from_pem`, which has no clock: the clock
        // of this source is the one the certificate will be presented under.
        ensure_not_expired(&identity, self.clock.as_ref())?;
        ensure_started(&identity, self.clock.as_ref())?;
        let identity = Arc::new(identity);
        self.publish(identity.clone())?;
        tracing::info!(
            spiffe_id = %identity.spiffe_id(),
            certificate_thumbprint = %identity.certificate_thumbprint(),
            not_after = identity.not_after().as_millis(),
            "workload identity replaced"
        );
        Ok(())
    }

    /// Reloads when the certificate chain or the trust bundle on disk differs
    /// from the one in use. Returns whether the identity was replaced.
    ///
    /// The private key is not read to decide this: a key that changes while
    /// its certificate stays the same can no longer match it.
    fn reload_if_changed(&self) -> Result<bool, IdentityError> {
        let paths = self.paths.as_ref().ok_or(IdentityError::NotFileBacked)?;
        let chain = certificates(
            &read_bounded(&paths.certificate_chain, IdentityPart::CertificateChain)?,
            IdentityPart::CertificateChain,
            MAX_CHAIN_CERTIFICATES,
        )?;
        let bundle = certificates(
            &read_bounded(&paths.trust_bundle, IdentityPart::TrustBundle)?,
            IdentityPart::TrustBundle,
            MAX_BUNDLE_CERTIFICATES,
        )?;
        if self.current().same_public_material(&chain, &bundle) {
            return Ok(false);
        }
        self.reload().map(|()| true)
    }

    /// Starts a task that polls the files every `interval` and reloads when
    /// they have changed. Must be called inside a Tokio runtime.
    ///
    /// A failed reload is logged and the previous identity stays in use; the
    /// next poll tries again. The task ends when the last reference to the
    /// source is dropped, or when the returned handle is aborted. Intervals
    /// shorter than [`MIN_RELOAD_INTERVAL`] are raised to it.
    pub fn spawn_reloader(self: &Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let source: Weak<Self> = Arc::downgrade(self);
        let period = interval.max(MIN_RELOAD_INTERVAL);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let Some(source) = source.upgrade() else {
                    return;
                };
                // File I/O blocks, so it runs off the async worker threads.
                let outcome = tokio::task::spawn_blocking(move || source.reload_if_changed()).await;
                match outcome {
                    Ok(Ok(_replaced)) => {}
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "identity reload failed; keeping the previous identity");
                    }
                    Err(join_error) => {
                        tracing::error!(%join_error, "identity reload task failed");
                    }
                }
            }
        })
    }
}

impl Drop for IdentitySource {
    fn drop(&mut self) {
        if let Some(task) = self.workload_task.get() {
            task.abort();
        }
    }
}

fn validate_workload_time(
    identity: &WorkloadIdentity,
    clock: &dyn Clock,
) -> Result<(), IdentityError> {
    ensure_not_expired(identity, clock)?;
    ensure_started(identity, clock)
}

impl fmt::Debug for IdentitySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentitySource")
            .field("current", &*self.current.borrow())
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

/// Refuses an identity whose certificate has already ended. Such an identity
/// would be installed in place of a working one and then never presented.
fn ensure_not_expired(identity: &WorkloadIdentity, clock: &dyn Clock) -> Result<(), IdentityError> {
    if identity.own.is_expired_at(clock.now()) {
        Err(IdentityError::Expired)
    } else {
        Ok(())
    }
}

/// Refuses a certificate that starts later than [`MAX_NOT_BEFORE_SKEW`] allows.
fn ensure_started(identity: &WorkloadIdentity, clock: &dyn Clock) -> Result<(), IdentityError> {
    if identity.not_before() > clock.now().plus(MAX_NOT_BEFORE_SKEW) {
        Err(IdentityError::NotYetValid)
    } else {
        Ok(())
    }
}

/// A digest of a set of trust anchors that does not depend on their order.
fn digest_of_bundle(bundle: &[CertificateDer<'_>]) -> Sha256Digest {
    let mut digests: Vec<Sha256Digest> = bundle
        .iter()
        .map(|anchor| tatarus_crypto::sha256(anchor.as_ref()))
        .collect();
    digests.sort_unstable();
    digests.dedup();
    let joined: Vec<u8> = digests
        .iter()
        .flat_map(|digest| digest.as_bytes().iter().copied())
        .collect();
    tatarus_crypto::sha256(&joined)
}

/// Parses every certificate in a PEM document, up to `max`.
fn certificates(
    pem: &[u8],
    part: IdentityPart,
    max: usize,
) -> Result<Vec<CertificateDer<'static>>, IdentityError> {
    if pem.len() > MAX_IDENTITY_FILE_BYTES {
        return Err(IdentityError::TooLarge { part });
    }
    let mut out = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        // The parser's own error can quote a line of the input, so it is not
        // carried along.
        let certificate = item.map_err(|_| IdentityError::Pem { part })?;
        if out.len() >= max {
            return Err(IdentityError::TooMany { part });
        }
        out.push(certificate);
    }
    if out.is_empty() {
        return Err(IdentityError::Empty { part });
    }
    Ok(out)
}

/// Parses the one private key in a PEM document into a signing key.
fn signing_key(pem: &[u8]) -> Result<Arc<dyn rustls::sign::SigningKey>, IdentityError> {
    let part = IdentityPart::PrivateKey;
    if pem.len() > MAX_IDENTITY_FILE_BYTES {
        return Err(IdentityError::TooLarge { part });
    }
    let mut keys = PrivateKeyDer::pem_slice_iter(pem);
    // The decoded key is wiped when this binding goes out of scope. The
    // signing key built from it lives inside the cryptographic library, which
    // clears its own copy when the key is freed.
    let key = Zeroizing::new(
        keys.next()
            .ok_or(IdentityError::Empty { part })?
            .map_err(|_| IdentityError::Pem { part })?,
    );
    // Exactly one key: with two, which one is "the" key would depend on the
    // reader.
    if let Some(extra) = keys.next() {
        drop(extra.map(Zeroizing::new));
        return Err(IdentityError::TooMany { part });
    }
    rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|_| IdentityError::UnsupportedKey)
}

/// Reads a whole file, refusing one that is not a regular file, is too large,
/// is writable by group or others, belongs to an account that is neither this
/// process's nor root's or, for the private key, is accessible to anyone but
/// its owner.
fn read_bounded(path: &Path, part: IdentityPart) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
    let read_error = |source| IdentityError::Read {
        part,
        path: path.to_owned(),
        source,
    };
    // Until fstat we cannot know whether this is a FIFO or even a terminal.
    // Do not wait for a writer or acquire a controlling terminal on open.
    let flags = rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOCTTY;
    let file = File::options()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
        .map_err(read_error)?;
    // The checks use the metadata of the open handle, so they describe the
    // file that is then read and not whatever the path names a moment later.
    let metadata = file.metadata().map_err(read_error)?;
    if !metadata.is_file() {
        return Err(IdentityError::NotAFile {
            part,
            path: path.to_owned(),
        });
    }
    let mode = metadata.mode() & 0o777;
    if part == IdentityPart::PrivateKey && mode & 0o077 != 0 {
        return Err(IdentityError::KeyFilePermissions {
            path: path.to_owned(),
            mode,
        });
    }
    if mode & 0o022 != 0 {
        return Err(IdentityError::FileWritableByOthers {
            part,
            path: path.to_owned(),
            mode,
        });
    }
    if !owner_may_control(metadata.uid(), rustix::process::geteuid().as_raw()) {
        return Err(IdentityError::FileOwner {
            part,
            path: path.to_owned(),
        });
    }
    // One byte more than the limit is read so that "exactly at the limit"
    // and "over it" can be told apart without trusting the reported size.
    let limit = u64::try_from(MAX_IDENTITY_FILE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    // A growing Vec can free old copies of the private key before zeroization.
    let mut contents = Zeroizing::new(if part == IdentityPart::PrivateKey {
        Vec::with_capacity(MAX_IDENTITY_FILE_BYTES.saturating_add(1))
    } else {
        Vec::new()
    });
    file.take(limit)
        .read_to_end(&mut contents)
        .map_err(read_error)?;
    if contents.len() > MAX_IDENTITY_FILE_BYTES {
        return Err(IdentityError::TooLarge { part });
    }
    Ok(contents)
}

/// Whether a file owned by `owner` is one this process, running as `effective`, may take to be
/// under its operator's control: its own, or root's, who can change the process anyway.
const fn owner_may_control(owner: u32, effective: u32) -> bool {
    owner == effective || owner == 0
}

#[cfg(test)]
#[path = "identity_separation_tests.rs"]
mod separation_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::{ManualClock, TrustDomain};

    use tatarus_devpki::{DevCa, LeafTemplate};

    #[test]
    fn an_expired_certificate_is_reported_at_once_and_then_once_in_an_interval_with_the_count() {
        let reports = ExpiryReports::new();
        let interval = u64::try_from(EXPIRY_REPORT_INTERVAL.as_millis()).unwrap();
        // The first refusal is reported when it happens.
        assert_eq!(reports.note_at(0), Some(1));
        // The ones that follow inside the interval are counted and not written.
        for now in 1..interval {
            assert_eq!(reports.note_at(now), None, "{now}");
        }
        // The next report says how many it stands for, itself included.
        assert_eq!(reports.note_at(interval), Some(interval));
        assert_eq!(reports.note_at(interval.saturating_add(1)), None);
        // A due time that cannot be moved further still reports and counts.
        assert_eq!(reports.note_at(u64::MAX), Some(2));
        assert_eq!(reports.note_at(u64::MAX), Some(1));
        assert_eq!(reports.note_at(u64::MAX - 1), None);
        assert_eq!(reports.drain_on_renewal(), 1);
        assert_eq!(reports.drain_on_renewal(), 0);
        // After renewal, the next expiry episode reports immediately again.
        assert_eq!(reports.note_at(0), Some(1));
    }

    #[test]
    fn a_file_is_under_control_when_it_is_the_processs_own_or_roots() {
        assert!(owner_may_control(1000, 1000));
        assert!(owner_may_control(0, 1000));
        assert!(owner_may_control(0, 0));
        assert!(!owner_may_control(1001, 1000));
        assert!(!owner_may_control(1000, 0));
    }

    #[test]
    fn workload_api_replacement_honors_not_before_skew_and_keeps_valid_identity_on_refusal() {
        let now = UnixMillis(1_800_000_000_000);
        let clock = Arc::new(ManualClock::new(now));
        let domain = TrustDomain::parse("dev.example").unwrap();
        let id = SpiffeId::parse("spiffe://dev.example/ns/agents/sa/worker").unwrap();
        let ca = DevCa::generate(&domain).unwrap();

        let initial_issued = ca
            .issue_unchecked(&LeafTemplate::workload(
                &id,
                None,
                Duration::from_secs(3600),
                now,
            ))
            .unwrap();
        let initial = WorkloadIdentity::from_pem(
            initial_issued.cert_chain_pem().as_bytes(),
            initial_issued.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let initial_thumbprint = *initial.certificate_thumbprint();
        let source = IdentitySource::fixed(initial, clock);

        // Replacement starting within MAX_NOT_BEFORE_SKEW (+30s <= 60s) is accepted.
        let mut within_skew_template =
            LeafTemplate::workload(&id, None, Duration::from_secs(3600), now);
        within_skew_template.not_before = now.plus(Duration::from_secs(30));
        within_skew_template.not_after = now.plus(Duration::from_secs(3600));
        let within_skew_issued = ca.issue_unchecked(&within_skew_template).unwrap();
        let within_skew = WorkloadIdentity::from_pem(
            within_skew_issued.cert_chain_pem().as_bytes(),
            within_skew_issued.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let accepted_thumbprint = *within_skew.certificate_thumbprint();
        assert!(source.replace_workload(within_skew).is_ok());
        assert_eq!(
            source.current().certificate_thumbprint(),
            &accepted_thumbprint
        );
        assert_ne!(accepted_thumbprint, initial_thumbprint);

        // Replacement beyond MAX_NOT_BEFORE_SKEW (+120s > 60s) is rejected while keeping
        // the current unexpired presentable identity intact.
        let mut over_skew_template =
            LeafTemplate::workload(&id, None, Duration::from_secs(3600), now);
        over_skew_template.not_before = now.plus(Duration::from_secs(120));
        over_skew_template.not_after = now.plus(Duration::from_secs(3600));
        let over_skew_issued = ca.issue_unchecked(&over_skew_template).unwrap();
        let over_skew = WorkloadIdentity::from_pem(
            over_skew_issued.cert_chain_pem().as_bytes(),
            over_skew_issued.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        assert!(matches!(
            source.replace_workload(over_skew),
            Err(IdentityError::NotYetValid)
        ));
        assert!(source.presentable().is_some());
        assert_eq!(
            source.current().certificate_thumbprint(),
            &accepted_thumbprint
        );
    }

    #[test]
    fn pinned_file_reload_rejects_changed_or_dropped_pod_uid() {
        use std::os::unix::fs::PermissionsExt;
        use tatarus_core::PodUid;

        let now = UnixMillis(1_800_000_000_000);
        let clock = Arc::new(ManualClock::new(now));
        let domain = TrustDomain::parse("dev.example").unwrap();
        let id = SpiffeId::parse("spiffe://dev.example/ns/agents/sa/worker").unwrap();
        let pod_a = PodUid::parse("pod-00000000-0000-4000-8000-00000000000a").unwrap();
        let pod_b = PodUid::parse("pod-00000000-0000-4000-8000-00000000000b").unwrap();
        let ca = DevCa::generate(&domain).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let paths = IdentityPaths {
            certificate_chain: dir.path().join("tls.crt"),
            private_key: dir.path().join("tls.key"),
            trust_bundle: dir.path().join("ca.crt"),
        };
        let write_identity = |pod: Option<&PodUid>| {
            let issued = ca
                .issue_unchecked(&LeafTemplate::workload(
                    &id,
                    pod,
                    Duration::from_secs(3600),
                    now,
                ))
                .unwrap();
            std::fs::write(&paths.certificate_chain, issued.cert_chain_pem()).unwrap();
            std::fs::write(&paths.private_key, issued.private_key_pem()).unwrap();
            std::fs::write(&paths.trust_bundle, ca.bundle_pem()).unwrap();
            std::fs::set_permissions(
                &paths.certificate_chain,
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            std::fs::set_permissions(&paths.private_key, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            std::fs::set_permissions(&paths.trust_bundle, std::fs::Permissions::from_mode(0o644))
                .unwrap();
        };

        write_identity(Some(&pod_a));
        let source = IdentitySource::from_files_pinned(paths.clone(), clock).unwrap();
        let initial_thumbprint = *source.current().certificate_thumbprint();

        // Reloading with a different pod_uid must fail closed.
        write_identity(Some(&pod_b));
        assert!(matches!(source.reload(), Err(IdentityError::PodUidChanged)));
        assert_eq!(
            source.current().certificate_thumbprint(),
            &initial_thumbprint
        );

        // Dropping pod_uid altogether must also fail closed.
        write_identity(None);
        assert!(matches!(source.reload(), Err(IdentityError::PodUidChanged)));
        assert_eq!(
            source.current().certificate_thumbprint(),
            &initial_thumbprint
        );

        // Reloading with the same pod_uid and same SPIFFE ID succeeds.
        write_identity(Some(&pod_a));
        assert!(source.reload().is_ok());
        assert_ne!(
            source.current().certificate_thumbprint(),
            &initial_thumbprint
        );
    }
}
