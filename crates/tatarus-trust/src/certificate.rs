//! Certificates that bind a short-lived working key to the one workload that
//! may use it.
//!
//! Long-lived keys stay in the key manager. A trust service signs with a key
//! it generated in memory, and a verifier accepts that key only together with
//! a certificate: a statement, signed by a root key of the right class, that
//! names the key, the workload and a validity window. See the architecture
//! specification, "Key management".
//!
//! # What a verifier enforces
//!
//! * The payload type is checked before the payload is read.
//! * The signature is from a pinned root of the class that may certify the
//!   claimed working class (issuer roots certify token-signing keys,
//!   revocation roots certify revocation-entry keys, and so on), and that
//!   root was in force when the certificate was issued.
//! * The validity window and the lifetime. The lifetime limit is enforced by
//!   the **verifier**, not trusted to the issuer, so a certificate that was
//!   mis-issued with a long life is useless.
//! * The certificate is not issued in the future, and not issued more than
//!   one lifetime before its window opens. Without the second rule, the
//!   holder of a root key that has since expired could sign a certificate
//!   dated back to when the root was still in force, with a window that is
//!   open now.
//! * The workload is in the trust domain of the pinned roots.
//!
//! # Node audit keys
//!
//! A node's audit key is not certified by a root. The enrolment service signs
//! it with its own working key (class
//! [`WorkingKeyClass::EnrolmentSigning`]), and the node presents the two
//! certificates together as a [`NodeChain`]. A receipt is verified long after
//! the enrolment key has expired, so the chain is checked as of the moment
//! the node certificate was issued: the enrolment certificate must have been
//! in force then, and only the node certificate must be in force now.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{EncodeError, Limits, canonical_bytes_of};
use tatarus_core::limits::{audit, keys};
use tatarus_core::{KeyCustody, KeyId, PodUid, SpiffeId, UnixMillis};
use tatarus_crypto::dsse::{self, DsseError, Envelope};
use tatarus_crypto::random::random_array;
use tatarus_crypto::{
    KeyManager, KeyManagerError, PublicKey, RandomError, RootKeyClass, RootSigner, Signer,
};

use crate::hex;
use crate::payload::{PayloadError, parse_canonical_exact};
use crate::payload_type;
use crate::roots::TrustRoots;

/// The value of the `schema` member of a key certificate.
pub const KEY_CERTIFICATE_SCHEMA: &str = "tatarusgate/key-certificate/v1";

/// The largest certificate payload a verifier reads. A certificate is a few
/// hundred bytes.
const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;

const LIMITS: Limits = Limits::new(MAX_CERTIFICATE_BYTES, 8, 200);

/// The kind of working key a certificate covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkingKeyClass {
    /// Signs delegation tokens. Certified by the issuer root.
    TokenSigning,
    /// Signs entries of the revocation list. Certified by the revocation
    /// root.
    RevocationEntry,
    /// Signs the freshness timestamp. Certified by the freshness root.
    Freshness,
    /// Signs the certificates of node audit keys. Certified by the enrolment
    /// root.
    EnrolmentSigning,
    /// A node's audit key. Certified by an enrolment signing key, not by a
    /// root.
    NodeAudit,
}

impl WorkingKeyClass {
    /// Every class, for code that must cover all of them.
    pub const ALL: [Self; 5] = [
        Self::TokenSigning,
        Self::RevocationEntry,
        Self::Freshness,
        Self::EnrolmentSigning,
        Self::NodeAudit,
    ];

    /// The stable snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TokenSigning => "token_signing",
            Self::RevocationEntry => "revocation_entry",
            Self::Freshness => "freshness",
            Self::EnrolmentSigning => "enrolment_signing",
            Self::NodeAudit => "node_audit",
        }
    }

    /// The root class that certifies keys of this class, or `None` for a
    /// class that no root certifies ([`Self::NodeAudit`]).
    #[must_use]
    pub const fn certifying_root(self) -> Option<RootKeyClass> {
        match self {
            Self::TokenSigning => Some(RootKeyClass::Issuer),
            Self::RevocationEntry => Some(RootKeyClass::Revocation),
            Self::Freshness => Some(RootKeyClass::Freshness),
            Self::EnrolmentSigning => Some(RootKeyClass::Enrolment),
            Self::NodeAudit => None,
        }
    }

    /// The longest validity window a certificate of this class may have, and
    /// the longest it may be issued ahead of its start.
    #[must_use]
    pub const fn max_lifetime(self) -> Duration {
        match self {
            Self::TokenSigning
            | Self::RevocationEntry
            | Self::Freshness
            | Self::EnrolmentSigning => keys::WORKING_KEY_TTL,
            Self::NodeAudit => audit::NODE_AUDIT_KEY_MAX_LIFE,
        }
    }
}

/// Why a string is not a certificate serial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a certificate serial is 32 lowercase hexadecimal characters")]
pub struct SerialParseError;

/// The serial of a certificate: 16 random bytes, written as 32 lowercase
/// hexadecimal characters.
///
/// The serial names one issuance in logs and in the revocation list. The
/// issuer draws it from the random source of [`tatarus_crypto`]; nothing in
/// the certificate depends on it being unpredictable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CertificateSerial([u8; 16]);

impl CertificateSerial {
    /// A fresh random serial.
    ///
    /// # Errors
    /// Returns [`RandomError`] when the random source fails. No certificate
    /// is issued without a serial.
    pub fn random() -> Result<Self, RandomError> {
        random_array::<16>().map(Self)
    }

    /// Parses 32 lowercase hexadecimal characters.
    ///
    /// # Errors
    /// Returns [`SerialParseError`] for any other text.
    pub fn from_hex(text: &str) -> Result<Self, SerialParseError> {
        hex::decode::<16>(text).map(Self).ok_or(SerialParseError)
    }

    /// The serial as 32 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
}

impl TryFrom<String> for CertificateSerial {
    type Error = SerialParseError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::from_hex(&text)
    }
}

impl From<CertificateSerial> for String {
    fn from(serial: CertificateSerial) -> Self {
        serial.to_hex()
    }
}

/// The certificate document as it is signed: the payload of a DSSE envelope of
/// type [`payload_type::KEY_CERTIFICATE`].
///
/// Nothing in a value of this type has been checked. Tooling and tests can
/// build one to see what a verifier does with it; trust comes only from
/// [`verify_key_certificate`] and [`verify_node_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCertificate {
    /// Always [`KEY_CERTIFICATE_SCHEMA`].
    pub schema: String,
    /// The kind of working key.
    pub class: WorkingKeyClass,
    /// The working key's public key.
    pub key: PublicKey,
    /// The one workload that may use the key.
    pub subject: SpiffeId,
    /// The pod instance, where the workload runs as a pod and attestation
    /// bound its UID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<PodUid>,
    /// When the certificate was signed.
    pub issued_at: UnixMillis,
    /// The first moment the key may be used.
    pub not_before: UnixMillis,
    /// The first moment the key may no longer be used.
    pub not_after: UnixMillis,
    /// The custody of the key manager that certified the key (for a node
    /// certificate, the custody of the enrolment certificate it descends
    /// from).
    pub custody: KeyCustody,
    /// Names this issuance.
    pub serial: CertificateSerial,
}

/// What an issuer decides about a certificate. The schema, the custody and
/// the serial are not the caller's to choose: the issuing function writes
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRequest {
    /// The kind of working key. It must be one that the root passed to
    /// [`issue_key_certificate`] may certify.
    pub class: WorkingKeyClass,
    /// The working key's public key.
    pub key: PublicKey,
    /// The one workload that may use the key.
    pub subject: SpiffeId,
    /// The pod instance, if any.
    pub pod_uid: Option<PodUid>,
    /// The time of issue, from the issuer's clock.
    pub issued_at: UnixMillis,
    /// The first moment the key may be used.
    pub not_before: UnixMillis,
    /// The first moment the key may no longer be used.
    pub not_after: UnixMillis,
}

/// What an enrolment service decides about a node's audit key certificate.
/// The class is always [`WorkingKeyClass::NodeAudit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCertificateRequest {
    /// The node's audit public key.
    pub key: PublicKey,
    /// The node's workload identity.
    pub subject: SpiffeId,
    /// The node's pod instance, if any.
    pub pod_uid: Option<PodUid>,
    /// The time of issue, from the enrolment service's clock. It must lie
    /// within the validity of the enrolment certificate.
    pub issued_at: UnixMillis,
    /// The first moment the key may be used.
    pub not_before: UnixMillis,
    /// The first moment the key may no longer be used.
    pub not_after: UnixMillis,
}

/// A node audit certificate together with the enrolment certificate that
/// vouches for the key that signed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeChain {
    /// The enrolment signing key's certificate, signed by an enrolment root.
    pub enrolment_certificate: Envelope,
    /// The node's audit key certificate, signed by the enrolment signing key.
    pub node_certificate: Envelope,
}

/// Why a certificate was not issued or not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertificateError {
    /// The envelope's payload type is not [`payload_type::KEY_CERTIFICATE`].
    #[error("the envelope is not a key certificate")]
    PayloadType,
    /// The payload could not be read as a certificate in canonical form.
    #[error(transparent)]
    Payload(#[from] PayloadError),
    /// The envelope's signatures were refused.
    #[error(transparent)]
    Dsse(#[from] DsseError),
    /// The `schema` member is not [`KEY_CERTIFICATE_SCHEMA`].
    #[error("the certificate has an unknown schema")]
    Schema,
    /// The certificate is for another class of working key than the verifier
    /// expected.
    #[error("the certificate is for another class of key than expected")]
    WrongClass,
    /// A certificate of this class is not signed by a root. Verify a node
    /// audit key with [`verify_node_chain`].
    #[error("no root certifies this class of key")]
    NotRootCertified,
    /// The root key class may not certify the requested working key class.
    #[error("this root key class does not certify that class of key")]
    WrongRootClass,
    /// No pinned root of the right class that was in force when the
    /// certificate was issued signed it.
    #[error("no root in force at the time of issue signed the certificate")]
    NoRootInForce,
    /// The window opens at or after the moment it closes.
    #[error("the certificate's validity window is empty")]
    EmptyWindow,
    /// The certificate was issued after it had already expired.
    #[error("the certificate was issued after it expired")]
    IssuedAfterExpiry,
    /// The window is longer than the class allows.
    #[error("the certificate's validity window is longer than its class allows")]
    LifetimeTooLong,
    /// The certificate was issued longer before its window opens than its
    /// class allows a window to last.
    #[error("the certificate was issued too long before its window opens")]
    IssuedTooEarly,
    /// A node audit certificate stays valid for longer after the moment it
    /// says it was issued than the class allows. The window and the lead
    /// time are each within the limit; together they are not.
    #[error("the certificate stays valid for longer after it was issued than its class allows")]
    ValidTooLongAfterIssue,
    /// The certificate claims to have been issued after the time it is being
    /// checked at.
    #[error("the certificate was issued in the future")]
    IssuedInFuture,
    /// The window has not opened yet.
    #[error("the certificate is not yet valid")]
    NotYetValid,
    /// The window has closed.
    #[error("the certificate has expired")]
    Expired,
    /// The workload is not in the trust domain of the pinned roots.
    #[error("the certificate names a workload outside the trust domain")]
    TrustDomain,
    /// The enrolment certificate was not in force when the node certificate
    /// was issued.
    #[error("the enrolment key was not in force when the node certificate was issued")]
    EnrolmentNotInForce,
    /// The enrolment certificate does not certify the key that is signing.
    #[error("the enrolment certificate is for another key than the signing key")]
    EnrolmentKeyMismatch,
    /// The key manager refused or could not sign.
    #[error("the key manager did not sign: {0}")]
    KeyManager(#[from] KeyManagerError),
    /// The certificate could not be written as canonical JSON.
    #[error("the certificate could not be encoded: {0}")]
    Encode(#[from] EncodeError),
    /// The random source failed, so there is no serial.
    #[error(transparent)]
    Random(#[from] RandomError),
}

/// A working key whose certificate has been verified.
///
/// A value of this type exists only as the result of
/// [`verify_key_certificate`] or [`verify_node_chain`]. Its fields are
/// private, so code that holds one cannot have skipped a check. It was
/// verified for one moment: a long-lived holder calls
/// [`is_valid_at`](Self::is_valid_at) again before each use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertifiedKey {
    key: PublicKey,
    class: WorkingKeyClass,
    subject: SpiffeId,
    pod_uid: Option<PodUid>,
    not_before: UnixMillis,
    not_after: UnixMillis,
    custody: KeyCustody,
    serial: CertificateSerial,
}

impl CertifiedKey {
    /// The working key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.key
    }

    /// The working key's identifier, computed from the key.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.key.key_id()
    }

    /// The kind of working key.
    #[must_use]
    pub fn class(&self) -> WorkingKeyClass {
        self.class
    }

    /// The one workload that may use the key.
    #[must_use]
    pub fn subject(&self) -> &SpiffeId {
        &self.subject
    }

    /// The pod instance the key is bound to, if any.
    #[must_use]
    pub fn pod_uid(&self) -> Option<&PodUid> {
        self.pod_uid.as_ref()
    }

    /// The first moment the key may be used.
    #[must_use]
    pub fn not_before(&self) -> UnixMillis {
        self.not_before
    }

    /// The first moment the key may no longer be used.
    #[must_use]
    pub fn not_after(&self) -> UnixMillis {
        self.not_after
    }

    /// The custody of the key's chain of trust: the weakest of the
    /// certificate's custody, every certificate above it, and the custody the
    /// trust roots declare. One evaluation link makes the whole chain
    /// evaluation.
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.custody
    }

    /// The serial of the certificate.
    #[must_use]
    pub fn serial(&self) -> &CertificateSerial {
        &self.serial
    }

    /// Whether `at` is inside the validity window: `not_before <= at <
    /// not_after`.
    #[must_use]
    pub fn is_valid_at(&self, at: UnixMillis) -> bool {
        self.not_before <= at && at < self.not_after
    }
}

/// The rules that depend on the certificate alone.
fn check_shape(cert: &KeyCertificate) -> Result<(), CertificateError> {
    if cert.schema != KEY_CERTIFICATE_SCHEMA {
        return Err(CertificateError::Schema);
    }
    if cert.not_before >= cert.not_after {
        return Err(CertificateError::EmptyWindow);
    }
    if cert.issued_at > cert.not_after {
        return Err(CertificateError::IssuedAfterExpiry);
    }
    let longest = cert.class.max_lifetime();
    if cert.not_after.since(cert.not_before) > longest {
        return Err(CertificateError::LifetimeTooLong);
    }
    if cert.not_before.since(cert.issued_at) > longest {
        return Err(CertificateError::IssuedTooEarly);
    }
    // `issued_at` is a time the signer wrote. For a node audit key the signer
    // is the enrolment key, whose certificate lasts hours and is checked only
    // at that time, so a thief of that key can write certificates long after
    // it expired, dated into its window. Without this rule such a certificate
    // could open a month after its date and last another month: about 60 days
    // from a time the thief chose. With it, a class lifetime at most.
    //
    // For this class only. A root-certified key lives for hours, so the same
    // stretch there is at most a day, and those keys are published ahead of
    // use on purpose, which this rule would refuse.
    if cert.class == WorkingKeyClass::NodeAudit && cert.not_after.since(cert.issued_at) > longest {
        return Err(CertificateError::ValidTooLongAfterIssue);
    }
    Ok(())
}

/// The rules that depend on the moment the certificate is used.
fn check_window(cert: &KeyCertificate, at: UnixMillis) -> Result<(), CertificateError> {
    if cert.issued_at > at {
        return Err(CertificateError::IssuedInFuture);
    }
    if at < cert.not_before {
        return Err(CertificateError::NotYetValid);
    }
    if at >= cert.not_after {
        return Err(CertificateError::Expired);
    }
    Ok(())
}

fn check_trust_domain(cert: &KeyCertificate, roots: &TrustRoots) -> Result<(), CertificateError> {
    if cert.subject.trust_domain() == roots.trust_domain().as_str() {
        Ok(())
    } else {
        Err(CertificateError::TrustDomain)
    }
}

fn check_payload_type(envelope: &Envelope) -> Result<(), CertificateError> {
    if envelope.payload_type == payload_type::KEY_CERTIFICATE {
        Ok(())
    } else {
        Err(CertificateError::PayloadType)
    }
}

fn certified(cert: KeyCertificate, custody: KeyCustody) -> CertifiedKey {
    CertifiedKey {
        key: cert.key,
        class: cert.class,
        subject: cert.subject,
        pod_uid: cert.pod_uid,
        not_before: cert.not_before,
        not_after: cert.not_after,
        custody,
        serial: cert.serial,
    }
}

/// Signs a certificate for a working key with a root key of the key manager.
///
/// The custody written into the certificate is [`KeyManager::custody`]. The
/// serial is drawn here. The caller chooses neither, so a software key store
/// cannot issue a certificate that claims hardware custody. The request is
/// held to the same rules a verifier applies, so a mis-configured issuer
/// learns at once instead of producing certificates that every verifier
/// refuses.
///
/// `caller` is the workload identity the key manager checks against its
/// access policy.
///
/// # Errors
/// Returns [`CertificateError`] when `root` may not certify the requested
/// class, when the window breaks a rule, when the key manager refuses or is
/// unavailable, or when the random source fails.
pub fn issue_key_certificate(
    key_manager: &dyn KeyManager,
    root: RootKeyClass,
    caller: &SpiffeId,
    request: CertificateRequest,
) -> Result<Envelope, CertificateError> {
    if request.class.certifying_root() != Some(root) {
        return Err(CertificateError::WrongRootClass);
    }
    let cert = KeyCertificate {
        schema: KEY_CERTIFICATE_SCHEMA.to_owned(),
        class: request.class,
        key: request.key,
        subject: request.subject,
        pod_uid: request.pod_uid,
        issued_at: request.issued_at,
        not_before: request.not_before,
        not_after: request.not_after,
        custody: key_manager.custody(),
        serial: CertificateSerial::random()?,
    };
    check_shape(&cert)?;
    let payload = canonical_bytes_of(&cert)?;
    let signer = RootSigner::new(key_manager, root, caller)?;
    Ok(dsse::sign(
        payload_type::KEY_CERTIFICATE,
        &payload,
        &[&signer],
    )?)
}

/// Signs a node's audit key certificate with an enrolment signing key and
/// returns it together with the enrolment certificate.
///
/// The enrolment certificate is read here only to refuse a request that no
/// verifier would accept: it must be for `enrolment_key`, and it must have
/// been in force at `request.issued_at`. It is not verified; the verifier
/// does that against the pinned roots. The custody of the node certificate is
/// the enrolment certificate's, since a node key cannot be better protected
/// than the key that vouches for it.
///
/// # Errors
/// Returns [`CertificateError`] when the enrolment certificate is not a
/// readable key certificate for `enrolment_key`, when it was not in force at
/// the time of issue, when the request breaks a rule, or when signing fails.
pub fn issue_node_certificate(
    enrolment_key: &dyn Signer,
    enrolment_cert: &Envelope,
    request: NodeCertificateRequest,
) -> Result<NodeChain, CertificateError> {
    check_payload_type(enrolment_cert)?;
    let enrolment: KeyCertificate = parse_canonical_exact(&enrolment_cert.payload, &LIMITS)?;
    if enrolment.class != WorkingKeyClass::EnrolmentSigning {
        return Err(CertificateError::WrongClass);
    }
    if enrolment.key != enrolment_key.public_key() {
        return Err(CertificateError::EnrolmentKeyMismatch);
    }
    check_window(&enrolment, request.issued_at)
        .map_err(|_| CertificateError::EnrolmentNotInForce)?;

    let cert = KeyCertificate {
        schema: KEY_CERTIFICATE_SCHEMA.to_owned(),
        class: WorkingKeyClass::NodeAudit,
        key: request.key,
        subject: request.subject,
        pod_uid: request.pod_uid,
        issued_at: request.issued_at,
        not_before: request.not_before,
        not_after: request.not_after,
        custody: enrolment.custody,
        serial: CertificateSerial::random()?,
    };
    check_shape(&cert)?;
    let payload = canonical_bytes_of(&cert)?;
    let node_certificate = dsse::sign(payload_type::KEY_CERTIFICATE, &payload, &[enrolment_key])?;
    Ok(NodeChain {
        enrolment_certificate: enrolment_cert.clone(),
        node_certificate,
    })
}

/// Checks everything about a root-signed certificate that does not depend on
/// the time of use: the type, the signature, the class, the shape, and that
/// the signing root was in force when the certificate was issued.
fn verify_root_signed(
    envelope: &Envelope,
    roots: &TrustRoots,
    expected_class: WorkingKeyClass,
) -> Result<KeyCertificate, CertificateError> {
    let root_class = expected_class
        .certifying_root()
        .ok_or(CertificateError::NotRootCertified)?;
    check_payload_type(envelope)?;

    // The key identifier in the envelope is only a question. It is answered
    // from the pinned roots, by the identifier computed from each root key.
    let resolve = |id: &KeyId| {
        roots
            .root_of_class_by_key(root_class, id)
            .map(|root| root.key.clone())
    };
    let verified = dsse::verify(envelope, &resolve, MAX_CERTIFICATE_BYTES)?;

    let cert: KeyCertificate = parse_canonical_exact(verified.payload(), &LIMITS)?;
    if cert.class != expected_class {
        return Err(CertificateError::WrongClass);
    }
    check_shape(&cert)?;
    check_trust_domain(&cert, roots)?;

    // The root must have been in force when it signed. It need not be in
    // force now: a root may be retired while the certificates it signed are
    // still usable. A window is at most 12 hours, and it may open up to 12
    // hours after the certificate was issued, because keys are published
    // ahead of use. So the last certificate a root signs is usable for almost
    // 24 hours after the root ends, and a root is retired with that in mind.
    let signed_in_force = verified.signers().iter().any(|id| {
        roots
            .root_of_class_by_key(root_class, id)
            .is_some_and(|root| root.is_valid_at(cert.issued_at))
    });
    if !signed_in_force {
        return Err(CertificateError::NoRootInForce);
    }
    Ok(cert)
}

/// Verifies a working key's certificate against the pinned roots.
///
/// `expected_class` is what the caller is about to use the key for. A
/// certificate for another class is refused even when it is otherwise
/// valid. The result is valid at `as_of` and says so only for that moment.
///
/// # Errors
/// Returns [`CertificateError`] for any rule that does not hold. A
/// certificate for [`WorkingKeyClass::NodeAudit`] is refused with
/// [`CertificateError::NotRootCertified`]: use [`verify_node_chain`].
pub fn verify_key_certificate(
    envelope: &Envelope,
    roots: &TrustRoots,
    expected_class: WorkingKeyClass,
    as_of: UnixMillis,
) -> Result<CertifiedKey, CertificateError> {
    let cert = verify_root_signed(envelope, roots, expected_class)?;
    check_window(&cert, as_of)?;
    let custody = cert.custody.weakest(roots.custody());
    Ok(certified(cert, custody))
}

/// Verifies a node's audit key certificate and the enrolment certificate
/// above it.
///
/// * The enrolment certificate is verified like any root-signed certificate,
///   except that it must have been in force when the node certificate was
///   **issued**, not now. Receipts are verified long after the enrolment key
///   has expired.
/// * The node certificate must be signed by the enrolment key and be in force
///   at `as_of`.
/// * The custody of the result is the weakest of the node certificate, the
///   enrolment certificate and the trust roots.
///
/// A node certificate signed directly by a root does not verify: only the
/// enrolment key can sign one.
///
/// # Errors
/// Returns [`CertificateError`] for any rule that does not hold.
pub fn verify_node_chain(
    chain: &NodeChain,
    roots: &TrustRoots,
    as_of: UnixMillis,
) -> Result<CertifiedKey, CertificateError> {
    let enrolment = verify_root_signed(
        &chain.enrolment_certificate,
        roots,
        WorkingKeyClass::EnrolmentSigning,
    )?;

    check_payload_type(&chain.node_certificate)?;
    let enrolment_key_id = enrolment.key.key_id();
    let resolve = |id: &KeyId| (*id == enrolment_key_id).then(|| enrolment.key.clone());
    let verified = dsse::verify(&chain.node_certificate, &resolve, MAX_CERTIFICATE_BYTES)?;

    let node: KeyCertificate = parse_canonical_exact(verified.payload(), &LIMITS)?;
    if node.class != WorkingKeyClass::NodeAudit {
        return Err(CertificateError::WrongClass);
    }
    check_shape(&node)?;
    check_trust_domain(&node, roots)?;

    // The enrolment key signed the node certificate at `node.issued_at`, so
    // that is the moment its certificate has to cover.
    check_window(&enrolment, node.issued_at).map_err(|_| CertificateError::EnrolmentNotInForce)?;
    check_window(&node, as_of)?;

    let custody = node
        .custody
        .weakest(enrolment.custody)
        .weakest(roots.custody());
    Ok(certified(node, custody))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use tatarus_canon::to_canonical_bytes;
    use tatarus_crypto::SigningKey;

    use super::*;
    use crate::statement::sign_statement;
    use crate::testkit::*;

    const ROOT_CLASSES: [(RootKeyClass, WorkingKeyClass); 4] = [
        (RootKeyClass::Issuer, WorkingKeyClass::TokenSigning),
        (RootKeyClass::Revocation, WorkingKeyClass::RevocationEntry),
        (RootKeyClass::Freshness, WorkingKeyClass::Freshness),
        (RootKeyClass::Enrolment, WorkingKeyClass::EnrolmentSigning),
    ];

    fn twelve_hours() -> Duration {
        keys::WORKING_KEY_TTL
    }

    fn thirty_days() -> Duration {
        audit::NODE_AUDIT_KEY_MAX_LIFE
    }

    fn millisecond() -> Duration {
        Duration::from_millis(1)
    }

    /// Roots for the four classes, in force from `T0` for 100 days.
    fn pinned(store: &Store, custody: KeyCustody) -> TrustRoots {
        load(&document(custody, store.certifying_roots(), Vec::new()))
    }

    fn request(
        class: WorkingKeyClass,
        key: &SigningKey,
        issued_at: UnixMillis,
    ) -> CertificateRequest {
        CertificateRequest {
            class,
            key: key.public_key(),
            subject: spiffe("workload"),
            pod_uid: None,
            issued_at,
            not_before: issued_at,
            not_after: issued_at.plus(twelve_hours()),
        }
    }

    fn issue(
        store: &Store,
        root: RootKeyClass,
        class: WorkingKeyClass,
        key: &SigningKey,
    ) -> Envelope {
        issue_key_certificate(
            &store.store,
            root,
            &store.caller(root),
            request(class, key, T0),
        )
        .unwrap()
    }

    fn payload_of(envelope: &Envelope) -> KeyCertificate {
        parse_canonical_exact(&envelope.payload, &LIMITS).unwrap()
    }

    // -- Issuing and verifying ------------------------------------------

    #[test]
    fn a_certificate_is_issued_and_verified_for_each_class() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        for (root, class) in ROOT_CLASSES {
            let key = working_key();
            let envelope = issue(&store, root, class, &key);
            assert_eq!(envelope.payload_type, payload_type::KEY_CERTIFICATE);

            let certified = verify_key_certificate(&envelope, &roots, class, T0).unwrap();
            assert_eq!(certified.public_key(), &key.public_key());
            assert_eq!(certified.key_id(), key.key_id());
            assert_eq!(certified.class(), class);
            assert_eq!(certified.subject(), &spiffe("workload"));
            assert_eq!(certified.pod_uid(), None);
            assert_eq!(certified.not_before(), T0);
            assert_eq!(certified.not_after(), T0.plus(twelve_hours()));
            assert_eq!(certified.custody(), KeyCustody::Evaluation);
            assert_eq!(certified.serial().to_hex().len(), 32);
        }
    }

    #[test]
    fn the_pod_instance_is_carried_into_the_certified_key() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let uid = PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33").unwrap();
        let mut req = request(WorkingKeyClass::TokenSigning, &key, T0);
        req.pod_uid = Some(uid.clone());
        let envelope = issue_key_certificate(
            &store.store,
            RootKeyClass::Issuer,
            &store.caller(RootKeyClass::Issuer),
            req,
        )
        .unwrap();
        let certified =
            verify_key_certificate(&envelope, &roots, WorkingKeyClass::TokenSigning, T0).unwrap();
        assert_eq!(certified.pod_uid(), Some(&uid));
    }

    #[test]
    fn serials_are_random_and_have_one_spelling() {
        let store = Store::new();
        let key = working_key();
        let a = payload_of(&issue(
            &store,
            RootKeyClass::Issuer,
            WorkingKeyClass::TokenSigning,
            &key,
        ));
        let b = payload_of(&issue(
            &store,
            RootKeyClass::Issuer,
            WorkingKeyClass::TokenSigning,
            &key,
        ));
        assert_ne!(a.serial, b.serial);

        let hex = a.serial.to_hex();
        assert_eq!(CertificateSerial::from_hex(&hex).unwrap(), a.serial);
        for bad in [
            hex.to_uppercase(),
            hex[1..].to_owned(),
            format!("{hex}0"),
            String::new(),
        ] {
            assert!(CertificateSerial::from_hex(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_issuer_refuses_a_root_that_may_not_certify_the_class() {
        let store = Store::new();
        let key = working_key();
        for (root, _) in ROOT_CLASSES {
            for class in WorkingKeyClass::ALL {
                let wanted = class.certifying_root();
                let result = issue_key_certificate(
                    &store.store,
                    root,
                    &store.caller(root),
                    request(class, &key, T0),
                );
                if wanted == Some(root) {
                    assert!(result.is_ok(), "{root} should certify {class:?}");
                } else {
                    assert_eq!(
                        result.unwrap_err(),
                        CertificateError::WrongRootClass,
                        "{root} must not certify {class:?}"
                    );
                }
            }
        }
        // The two root classes that certify nothing.
        for root in [RootKeyClass::LedgerCheckpoint, RootKeyClass::AgentCard] {
            let result = issue_key_certificate(
                &store.store,
                root,
                &store.caller(root),
                request(WorkingKeyClass::TokenSigning, &key, T0),
            );
            assert_eq!(result.unwrap_err(), CertificateError::WrongRootClass);
        }
    }

    #[test]
    fn the_key_manager_decides_who_may_sign() {
        let store = Store::new();
        let key = working_key();
        // The freshness workload may not use the issuer root.
        let result = issue_key_certificate(
            &store.store,
            RootKeyClass::Issuer,
            &store.caller(RootKeyClass::Freshness),
            request(WorkingKeyClass::TokenSigning, &key, T0),
        );
        assert!(matches!(
            result,
            Err(CertificateError::Dsse(DsseError::Sign(
                tatarus_crypto::SignError::Denied
            )))
        ));
    }

    #[test]
    fn a_certificate_for_the_wrong_class_is_refused() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let envelope = issue(
            &store,
            RootKeyClass::Issuer,
            WorkingKeyClass::TokenSigning,
            &key,
        );
        // The signature is by the issuer root, and the root class that a
        // freshness key needs is not that one.
        for expected in [
            WorkingKeyClass::RevocationEntry,
            WorkingKeyClass::Freshness,
            WorkingKeyClass::EnrolmentSigning,
        ] {
            assert!(matches!(
                verify_key_certificate(&envelope, &roots, expected, T0),
                Err(CertificateError::Dsse(_))
            ));
        }
    }

    #[test]
    fn a_class_written_into_a_certificate_must_match_the_root_that_signed_it() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        // The issuer root signs a certificate that calls itself a freshness
        // key. It is signed by a pinned issuer root, so the signature is
        // fine, and the class is the only thing wrong.
        let cert = certificate(
            WorkingKeyClass::Freshness,
            &key.public_key(),
            T0,
            T0,
            T0.plus(twelve_hours()),
        );
        let envelope = store.forge(RootKeyClass::Issuer, &cert);
        assert_eq!(
            verify_key_certificate(&envelope, &roots, WorkingKeyClass::TokenSigning, T0)
                .unwrap_err(),
            CertificateError::WrongClass
        );
        // Asked for what it claims, the issuer root is not the one that may
        // certify it.
        assert!(matches!(
            verify_key_certificate(&envelope, &roots, WorkingKeyClass::Freshness, T0),
            Err(CertificateError::Dsse(_))
        ));
    }

    // -- Windows and lifetimes ------------------------------------------

    #[test]
    fn the_window_is_open_at_its_start_and_closed_at_its_end() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let envelope = issue(
            &store,
            RootKeyClass::Issuer,
            WorkingKeyClass::TokenSigning,
            &key,
        );
        let class = WorkingKeyClass::TokenSigning;

        assert!(verify_key_certificate(&envelope, &roots, class, T0).is_ok());
        let last = T0.plus(twelve_hours()).minus(millisecond());
        assert!(verify_key_certificate(&envelope, &roots, class, last).is_ok());
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0.plus(twelve_hours())).unwrap_err(),
            CertificateError::Expired
        );
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0.plus(days(40))).unwrap_err(),
            CertificateError::Expired
        );
        // Before issue: the certificate is not yet valid, and it is also
        // dated in the future. Either way it is refused.
        assert!(verify_key_certificate(&envelope, &roots, class, T0.minus(millisecond())).is_err());
    }

    #[test]
    fn a_certificate_issued_ahead_of_its_window_is_not_yet_valid_until_it_opens() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let mut req = request(WorkingKeyClass::TokenSigning, &key, T0);
        req.not_before = T0.plus(HOUR);
        req.not_after = T0.plus(HOUR).plus(twelve_hours());
        let envelope = issue_key_certificate(
            &store.store,
            RootKeyClass::Issuer,
            &store.caller(RootKeyClass::Issuer),
            req,
        )
        .unwrap();
        let class = WorkingKeyClass::TokenSigning;
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0.plus(HOUR).minus(millisecond()))
                .unwrap_err(),
            CertificateError::NotYetValid
        );
        assert!(verify_key_certificate(&envelope, &roots, class, T0.plus(HOUR)).is_ok());
    }

    #[test]
    fn a_window_longer_than_the_limit_is_refused_by_the_verifier() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        for (root, class) in ROOT_CLASSES {
            let longest = class.max_lifetime();
            assert_eq!(longest, keys::WORKING_KEY_TTL);

            let exact = certificate(class, &key.public_key(), T0, T0, T0.plus(longest));
            let envelope = store.forge(root, &exact);
            assert!(
                verify_key_certificate(&envelope, &roots, class, T0).is_ok(),
                "{class:?}"
            );

            let over = certificate(
                class,
                &key.public_key(),
                T0,
                T0,
                T0.plus(longest).plus(millisecond()),
            );
            let envelope = store.forge(root, &over);
            assert_eq!(
                verify_key_certificate(&envelope, &roots, class, T0).unwrap_err(),
                CertificateError::LifetimeTooLong,
                "{class:?}"
            );
            // The issuing function holds itself to the same rule.
            let mut req = request(class, &key, T0);
            req.not_after = T0.plus(longest).plus(millisecond());
            assert_eq!(
                issue_key_certificate(&store.store, root, &store.caller(root), req).unwrap_err(),
                CertificateError::LifetimeTooLong
            );
        }
    }

    #[test]
    fn a_certificate_issued_too_long_before_its_window_or_in_the_future_is_refused() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let root = RootKeyClass::Issuer;

        // Backdated: dated to a time the signing root was in force, with a
        // window that is open now. This is what the holder of an expired
        // root key would write.
        let now = T0.plus(days(10));
        let backdated = certificate(class, &key.public_key(), T0, now, now.plus(HOUR));
        let envelope = store.forge(root, &backdated);
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, now).unwrap_err(),
            CertificateError::IssuedTooEarly
        );

        // Dated after the moment it is checked at.
        let future = certificate(class, &key.public_key(), T0.plus(HOUR), T0, T0.plus(HOUR));
        let envelope = store.forge(root, &future);
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0).unwrap_err(),
            CertificateError::IssuedInFuture
        );

        // Issued after it had expired.
        let late = certificate(
            class,
            &key.public_key(),
            T0.plus(hours(2)),
            T0,
            T0.plus(HOUR),
        );
        let envelope = store.forge(root, &late);
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0).unwrap_err(),
            CertificateError::IssuedAfterExpiry
        );

        // An empty window.
        let empty = certificate(class, &key.public_key(), T0, T0, T0);
        let envelope = store.forge(root, &empty);
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0).unwrap_err(),
            CertificateError::EmptyWindow
        );

        // The limit on how far ahead of its window a certificate may be
        // issued is the class's lifetime: exactly that is accepted, one
        // millisecond more is not.
        let opens = T0.plus(twelve_hours());
        let at_limit = certificate(class, &key.public_key(), T0, opens, opens.plus(HOUR));
        let envelope = store.forge(root, &at_limit);
        assert!(verify_key_certificate(&envelope, &roots, class, opens).is_ok());
        let over = certificate(
            class,
            &key.public_key(),
            T0,
            opens.plus(millisecond()),
            opens.plus(HOUR),
        );
        let envelope = store.forge(root, &over);
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, opens.plus(millisecond()))
                .unwrap_err(),
            CertificateError::IssuedTooEarly
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// A certificate verifies at exactly the moments inside its window.
        #[test]
        fn verification_agrees_with_the_window(offset in -(3 * 3_600_000i64)..=(16 * 3_600_000i64)) {
            let store = Store::new();
            let roots = pinned(&store, KeyCustody::Evaluation);
            let key = working_key();
            let envelope = issue(&store, RootKeyClass::Issuer, WorkingKeyClass::TokenSigning, &key);
            let at = UnixMillis(T0.0.saturating_add(offset));
            let inside = (0..12 * 3_600_000).contains(&offset);
            let result = verify_key_certificate(&envelope, &roots, WorkingKeyClass::TokenSigning, at);
            prop_assert_eq!(result.is_ok(), inside);
        }
    }

    // -- Roots ----------------------------------------------------------

    #[test]
    fn a_certificate_signed_by_a_key_that_is_not_a_pinned_root_is_refused() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        // Another deployment's key store has a root of the same class.
        let other = Store::new();
        let key = working_key();
        let envelope = issue(
            &other,
            RootKeyClass::Issuer,
            WorkingKeyClass::TokenSigning,
            &key,
        );
        assert!(matches!(
            verify_key_certificate(&envelope, &roots, WorkingKeyClass::TokenSigning, T0),
            Err(CertificateError::Dsse(_))
        ));
        // A working key that signs its own certificate is not a root either.
        let own = certificate(
            WorkingKeyClass::TokenSigning,
            &key.public_key(),
            T0,
            T0,
            T0.plus(HOUR),
        );
        let bytes = to_canonical_bytes(&tatarus_canon::to_value(&own).unwrap());
        let envelope = sign_statement(payload_type::KEY_CERTIFICATE, &bytes, &[&key]).unwrap();
        assert!(matches!(
            verify_key_certificate(&envelope, &roots, WorkingKeyClass::TokenSigning, T0),
            Err(CertificateError::Dsse(_))
        ));
    }

    #[test]
    fn the_signing_root_must_have_been_in_force_when_it_signed() {
        let store = Store::new();
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let envelope = issue(&store, RootKeyClass::Issuer, class, &key);
        let at = T0.plus(HOUR);

        // The root starts after the certificate says it was issued: refused.
        let mut late_root = store.certifying_roots();
        late_root[0].not_before = T0.plus(HOUR);
        let roots = load(&document(KeyCustody::Evaluation, late_root, Vec::new()));
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, at).unwrap_err(),
            CertificateError::NoRootInForce
        );

        // The root had ended when the certificate says it was issued: refused.
        let mut early_end = store.certifying_roots();
        early_end[0].not_after = T0;
        early_end[0].not_before = T0.minus(DAY);
        let roots = load(&document(KeyCustody::Evaluation, early_end, Vec::new()));
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, at).unwrap_err(),
            CertificateError::NoRootInForce
        );

        // The root was in force at issue and has been retired since: the
        // certificate is still inside its own window, and it is accepted.
        let mut retired = store.certifying_roots();
        retired[0].not_after = T0.plus(HOUR);
        let roots = load(&document(KeyCustody::Evaluation, retired, Vec::new()));
        assert!(verify_key_certificate(&envelope, &roots, class, T0.plus(hours(2))).is_ok());
    }

    #[test]
    fn a_root_in_the_file_for_a_later_time_cannot_sign_for_now() {
        // The next root is published before it is used. Its holder must not
        // be able to date a certificate into the root's future and have it
        // accepted now.
        let store = Store::new();
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let mut next = store.certifying_roots();
        next[0].not_before = T0.plus(hours(6));
        let roots = load(&document(KeyCustody::Evaluation, next, Vec::new()));
        let future = certificate(
            class,
            &key.public_key(),
            T0.plus(hours(6)),
            T0,
            T0.plus(twelve_hours()),
        );
        let envelope = store.forge(RootKeyClass::Issuer, &future);
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0.plus(HOUR)).unwrap_err(),
            CertificateError::IssuedInFuture
        );
    }

    #[test]
    fn a_workload_outside_the_trust_domain_is_refused() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let mut cert = certificate(
            WorkingKeyClass::TokenSigning,
            &key.public_key(),
            T0,
            T0,
            T0.plus(HOUR),
        );
        cert.subject = SpiffeId::parse("spiffe://other.example/ns/a/sa/b").unwrap();
        let envelope = store.forge(RootKeyClass::Issuer, &cert);
        assert_eq!(
            verify_key_certificate(&envelope, &roots, WorkingKeyClass::TokenSigning, T0)
                .unwrap_err(),
            CertificateError::TrustDomain
        );
    }

    // -- Payload type, form and tampering --------------------------------

    #[test]
    fn a_certificate_whose_payload_type_was_swapped_is_refused() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let mut envelope = issue(&store, RootKeyClass::Issuer, class, &key);
        for other in payload_type::ALL {
            if other == payload_type::KEY_CERTIFICATE {
                continue;
            }
            envelope.payload_type = other.to_owned();
            assert_eq!(
                verify_key_certificate(&envelope, &roots, class, T0).unwrap_err(),
                CertificateError::PayloadType,
                "{other}"
            );
        }
    }

    #[test]
    fn a_signature_on_another_kind_of_statement_is_not_a_certificate() {
        // The issuer root signs a document of another kind whose bytes happen
        // to be a well-formed certificate. Relabelled as a certificate, the
        // signature no longer verifies: DSSE signs the type with the payload.
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let cert = certificate(
            WorkingKeyClass::TokenSigning,
            &key.public_key(),
            T0,
            T0,
            T0.plus(HOUR),
        );
        let bytes = tatarus_canon::canonical_bytes_of(&cert).unwrap();
        let caller = store.caller(RootKeyClass::Issuer);
        let signer = RootSigner::new(&store.store, RootKeyClass::Issuer, &caller).unwrap();
        let mut envelope = dsse::sign(payload_type::REVOCATION_ENTRY, &bytes, &[&signer]).unwrap();
        envelope.payload_type = payload_type::KEY_CERTIFICATE.to_owned();
        assert!(matches!(
            verify_key_certificate(&envelope, &roots, WorkingKeyClass::TokenSigning, T0),
            Err(CertificateError::Dsse(_))
        ));
    }

    #[test]
    fn a_certificate_that_is_not_canonical_is_refused() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let cert = certificate(class, &key.public_key(), T0, T0, T0.plus(HOUR));
        let pretty = serde_json::to_vec_pretty(&cert).unwrap();
        let caller = store.caller(RootKeyClass::Issuer);
        let signer = RootSigner::new(&store.store, RootKeyClass::Issuer, &caller).unwrap();
        let envelope = dsse::sign(payload_type::KEY_CERTIFICATE, &pretty, &[&signer]).unwrap();
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0).unwrap_err(),
            CertificateError::Payload(PayloadError::NotCanonical)
        );
    }

    #[test]
    fn a_certificate_has_exactly_one_byte_representation() {
        // `"pod_uid":null` is canonical JSON and reads as an absent pod UID,
        // so without a check on the typed value two different byte strings
        // would be one certificate. A digest or a log of "the certificate"
        // would then depend on which one a party held.
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let cert = certificate(class, &key.public_key(), T0, T0, T0.plus(HOUR));
        let mut json = serde_json::to_value(&cert).unwrap();
        json["pod_uid"] = serde_json::Value::Null;
        let bytes = to_canonical_bytes(&tatarus_canon::from_serde_json(&json).unwrap());
        assert_ne!(bytes, tatarus_canon::canonical_bytes_of(&cert).unwrap());
        let caller = store.caller(RootKeyClass::Issuer);
        let signer = RootSigner::new(&store.store, RootKeyClass::Issuer, &caller).unwrap();
        let envelope = dsse::sign(payload_type::KEY_CERTIFICATE, &bytes, &[&signer]).unwrap();
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0).unwrap_err(),
            CertificateError::Payload(PayloadError::NotCanonical)
        );
    }

    #[test]
    fn a_wrong_schema_and_unknown_members_are_refused() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let mut cert = certificate(class, &key.public_key(), T0, T0, T0.plus(HOUR));
        cert.schema = "tatarusgate/key-certificate/v2".to_owned();
        let envelope = store.forge(RootKeyClass::Issuer, &cert);
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0).unwrap_err(),
            CertificateError::Schema
        );

        let good = certificate(class, &key.public_key(), T0, T0, T0.plus(HOUR));
        let mut json = serde_json::to_value(&good).unwrap();
        json["admin"] = true.into();
        let bytes = to_canonical_bytes(&tatarus_canon::from_serde_json(&json).unwrap());
        let caller = store.caller(RootKeyClass::Issuer);
        let signer = RootSigner::new(&store.store, RootKeyClass::Issuer, &caller).unwrap();
        let envelope = dsse::sign(payload_type::KEY_CERTIFICATE, &bytes, &[&signer]).unwrap();
        assert!(matches!(
            verify_key_certificate(&envelope, &roots, class, T0),
            Err(CertificateError::Payload(PayloadError::Decode(_)))
        ));
    }

    #[test]
    fn a_changed_payload_or_signature_is_refused() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let envelope = issue(&store, RootKeyClass::Issuer, class, &key);

        let mut changed = envelope.clone();
        let last = changed.payload.len() - 1;
        changed.payload[last] ^= 0x01;
        assert!(verify_key_certificate(&changed, &roots, class, T0).is_err());

        let mut changed = envelope.clone();
        changed.signatures[0].sig[0] ^= 0x01;
        assert!(verify_key_certificate(&changed, &roots, class, T0).is_err());

        let mut none = envelope;
        none.signatures.clear();
        assert!(verify_key_certificate(&none, &roots, class, T0).is_err());
    }

    #[test]
    fn a_node_audit_certificate_is_not_accepted_as_a_root_signed_certificate() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let envelope = issue(
            &store,
            RootKeyClass::Enrolment,
            WorkingKeyClass::EnrolmentSigning,
            &key,
        );
        assert_eq!(
            verify_key_certificate(&envelope, &roots, WorkingKeyClass::NodeAudit, T0).unwrap_err(),
            CertificateError::NotRootCertified
        );
    }

    // -- Custody --------------------------------------------------------

    #[test]
    fn custody_is_the_weakest_of_the_certificate_and_the_roots() {
        let store = Store::new();
        let hardware = HardwareManager(&store.store);
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let caller = store.caller(RootKeyClass::Issuer);
        let by_hardware = issue_key_certificate(
            &hardware,
            RootKeyClass::Issuer,
            &caller,
            request(class, &key, T0),
        )
        .unwrap();
        let by_software = issue(&store, RootKeyClass::Issuer, class, &key);
        assert_eq!(payload_of(&by_hardware).custody, KeyCustody::Hardware);
        assert_eq!(payload_of(&by_software).custody, KeyCustody::Evaluation);

        let hardware_roots = pinned(&store, KeyCustody::Hardware);
        let evaluation_roots = pinned(&store, KeyCustody::Evaluation);
        let custody = |envelope: &Envelope, roots: &TrustRoots| {
            verify_key_certificate(envelope, roots, class, T0)
                .unwrap()
                .custody()
        };
        assert_eq!(custody(&by_hardware, &hardware_roots), KeyCustody::Hardware);
        assert_eq!(
            custody(&by_hardware, &evaluation_roots),
            KeyCustody::Evaluation
        );
        assert_eq!(
            custody(&by_software, &hardware_roots),
            KeyCustody::Evaluation
        );
        assert_eq!(
            custody(&by_software, &evaluation_roots),
            KeyCustody::Evaluation
        );
    }

    #[test]
    fn a_certificate_that_claims_hardware_under_evaluation_roots_is_still_evaluation() {
        let store = Store::new();
        let key = working_key();
        let mut cert = certificate(
            WorkingKeyClass::TokenSigning,
            &key.public_key(),
            T0,
            T0,
            T0.plus(HOUR),
        );
        cert.custody = KeyCustody::Hardware;
        let envelope = store.forge(RootKeyClass::Issuer, &cert);
        let roots = pinned(&store, KeyCustody::Evaluation);
        let certified =
            verify_key_certificate(&envelope, &roots, WorkingKeyClass::TokenSigning, T0).unwrap();
        assert_eq!(certified.custody(), KeyCustody::Evaluation);
    }

    // -- Node chains ----------------------------------------------------

    struct Chain {
        store: Store,
        roots: TrustRoots,
        enrolment_key: SigningKey,
        enrolment_cert: Envelope,
        node_key: SigningKey,
    }

    fn chain_world() -> Chain {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let enrolment_key = working_key();
        let enrolment_cert = issue(
            &store,
            RootKeyClass::Enrolment,
            WorkingKeyClass::EnrolmentSigning,
            &enrolment_key,
        );
        Chain {
            store,
            roots,
            enrolment_key,
            enrolment_cert,
            node_key: working_key(),
        }
    }

    fn node_request(world: &Chain, issued_at: UnixMillis) -> NodeCertificateRequest {
        NodeCertificateRequest {
            key: world.node_key.public_key(),
            subject: spiffe("node-7"),
            pod_uid: None,
            issued_at,
            not_before: issued_at,
            not_after: issued_at.plus(thirty_days()),
        }
    }

    /// A node certificate signed by the enrolment key as it is, with no
    /// check of the kind `issue_node_certificate` makes.
    fn forged_chain(world: &Chain, node: &KeyCertificate) -> NodeChain {
        let bytes = tatarus_canon::canonical_bytes_of(node).unwrap();
        NodeChain {
            enrolment_certificate: world.enrolment_cert.clone(),
            node_certificate: dsse::sign(
                payload_type::KEY_CERTIFICATE,
                &bytes,
                &[&world.enrolment_key],
            )
            .unwrap(),
        }
    }

    fn node_cert(world: &Chain, issued_at: UnixMillis, not_after: UnixMillis) -> KeyCertificate {
        certificate(
            WorkingKeyClass::NodeAudit,
            &world.node_key.public_key(),
            issued_at,
            issued_at,
            not_after,
        )
    }

    #[test]
    fn a_node_chain_verifies_long_after_the_enrolment_key_expired() {
        let world = chain_world();
        let chain = issue_node_certificate(
            &world.enrolment_key,
            &world.enrolment_cert,
            node_request(&world, T0.plus(HOUR)),
        )
        .unwrap();
        // Right after issue.
        let certified = verify_node_chain(&chain, &world.roots, T0.plus(HOUR)).unwrap();
        assert_eq!(certified.class(), WorkingKeyClass::NodeAudit);
        assert_eq!(certified.public_key(), &world.node_key.public_key());
        assert_eq!(certified.subject(), &spiffe("node-7"));
        assert_eq!(certified.not_after(), T0.plus(HOUR).plus(thirty_days()));
        // Twenty days later the enrolment key has long expired.
        let later = T0.plus(days(20));
        assert!(
            verify_key_certificate(
                &world.enrolment_cert,
                &world.roots,
                WorkingKeyClass::EnrolmentSigning,
                later
            )
            .is_err()
        );
        assert!(verify_node_chain(&chain, &world.roots, later).is_ok());
        // The node certificate has its own end.
        let end = T0.plus(HOUR).plus(thirty_days());
        assert!(verify_node_chain(&chain, &world.roots, end.minus(millisecond())).is_ok());
        assert_eq!(
            verify_node_chain(&chain, &world.roots, end).unwrap_err(),
            CertificateError::Expired
        );
        assert!(verify_node_chain(&chain, &world.roots, T0.minus(millisecond())).is_err());
    }

    #[test]
    fn a_node_certificate_issued_outside_the_enrolment_keys_validity_is_refused() {
        let world = chain_world();
        let enrolment_end = T0.plus(twelve_hours());
        for issued_at in [
            enrolment_end,
            enrolment_end.plus(HOUR),
            T0.minus(millisecond()),
        ] {
            // The issuing function refuses.
            assert_eq!(
                issue_node_certificate(
                    &world.enrolment_key,
                    &world.enrolment_cert,
                    node_request(&world, issued_at),
                )
                .unwrap_err(),
                CertificateError::EnrolmentNotInForce,
                "{issued_at:?}"
            );
            // And so does the verifier, for a chain made without it.
            let node = node_cert(&world, issued_at, issued_at.plus(DAY));
            let chain = forged_chain(&world, &node);
            let as_of = issued_at.plus(HOUR);
            assert_eq!(
                verify_node_chain(&chain, &world.roots, as_of).unwrap_err(),
                CertificateError::EnrolmentNotInForce,
                "{issued_at:?}"
            );
        }
        // The last moment inside the window is fine.
        let last = enrolment_end.minus(millisecond());
        assert!(
            issue_node_certificate(
                &world.enrolment_key,
                &world.enrolment_cert,
                node_request(&world, last),
            )
            .is_ok()
        );
    }

    #[test]
    fn a_node_certificate_signed_directly_by_a_root_is_refused() {
        let world = chain_world();
        let node = node_cert(&world, T0, T0.plus(DAY));
        // By the enrolment root, in the slot of the node certificate.
        let by_root = world.store.forge(RootKeyClass::Enrolment, &node);
        let chain = NodeChain {
            enrolment_certificate: world.enrolment_cert.clone(),
            node_certificate: by_root.clone(),
        };
        assert!(matches!(
            verify_node_chain(&chain, &world.roots, T0),
            Err(CertificateError::Dsse(_))
        ));
        // In the slot of the enrolment certificate, claiming to be one.
        let chain = NodeChain {
            enrolment_certificate: by_root.clone(),
            node_certificate: by_root,
        };
        assert_eq!(
            verify_node_chain(&chain, &world.roots, T0).unwrap_err(),
            CertificateError::WrongClass
        );
        // And as a single certificate, whichever root signs it.
        for (root, _) in ROOT_CLASSES {
            let envelope = world.store.forge(root, &node);
            assert_eq!(
                verify_key_certificate(&envelope, &world.roots, WorkingKeyClass::NodeAudit, T0)
                    .unwrap_err(),
                CertificateError::NotRootCertified
            );
        }
    }

    #[test]
    fn a_node_certificate_signed_by_another_key_than_the_enrolment_key_is_refused() {
        let world = chain_world();
        let stranger = working_key();
        let node = node_cert(&world, T0, T0.plus(DAY));
        let bytes = tatarus_canon::canonical_bytes_of(&node).unwrap();
        let chain = NodeChain {
            enrolment_certificate: world.enrolment_cert.clone(),
            node_certificate: dsse::sign(payload_type::KEY_CERTIFICATE, &bytes, &[&stranger])
                .unwrap(),
        };
        assert!(matches!(
            verify_node_chain(&chain, &world.roots, T0),
            Err(CertificateError::Dsse(_))
        ));
        // The node signing its own certificate is the same case.
        let chain = NodeChain {
            enrolment_certificate: world.enrolment_cert.clone(),
            node_certificate: dsse::sign(payload_type::KEY_CERTIFICATE, &bytes, &[&world.node_key])
                .unwrap(),
        };
        assert!(matches!(
            verify_node_chain(&chain, &world.roots, T0),
            Err(CertificateError::Dsse(_))
        ));
    }

    #[test]
    fn a_node_certificate_of_another_payload_type_is_refused() {
        // The enrolment key signs the node certificate's bytes under the type
        // of a receipt. The signature is valid for that pair, so only the
        // type check stops a signature made for one kind of statement from
        // being read as a certificate.
        let world = chain_world();
        let node = node_cert(&world, T0, T0.plus(DAY));
        let bytes = tatarus_canon::canonical_bytes_of(&node).unwrap();
        let chain = NodeChain {
            enrolment_certificate: world.enrolment_cert.clone(),
            node_certificate: dsse::sign(payload_type::RECEIPT, &bytes, &[&world.enrolment_key])
                .unwrap(),
        };
        assert_eq!(
            verify_node_chain(&chain, &world.roots, T0).unwrap_err(),
            CertificateError::PayloadType
        );
        // The same bytes under the right type are accepted, so the refusal
        // above is about the type and nothing else.
        let chain = forged_chain(&world, &node);
        assert!(verify_node_chain(&chain, &world.roots, T0).is_ok());
    }

    #[test]
    fn the_enrolment_certificate_of_a_chain_must_be_an_enrolment_certificate() {
        let world = chain_world();
        // A token-signing key's certificate in the enrolment slot.
        let token_key = working_key();
        let token_cert = issue(
            &world.store,
            RootKeyClass::Issuer,
            WorkingKeyClass::TokenSigning,
            &token_key,
        );
        let node = node_cert(&world, T0, T0.plus(DAY));
        let bytes = tatarus_canon::canonical_bytes_of(&node).unwrap();
        let chain = NodeChain {
            enrolment_certificate: token_cert,
            node_certificate: dsse::sign(payload_type::KEY_CERTIFICATE, &bytes, &[&token_key])
                .unwrap(),
        };
        assert!(verify_node_chain(&chain, &world.roots, T0).is_err());
    }

    #[test]
    fn a_node_certificate_longer_than_thirty_days_is_refused() {
        let world = chain_world();
        let node = node_cert(&world, T0, T0.plus(thirty_days()));
        assert!(verify_node_chain(&forged_chain(&world, &node), &world.roots, T0).is_ok());
        let node = node_cert(&world, T0, T0.plus(thirty_days()).plus(millisecond()));
        assert_eq!(
            verify_node_chain(&forged_chain(&world, &node), &world.roots, T0).unwrap_err(),
            CertificateError::LifetimeTooLong
        );
        let mut req = node_request(&world, T0);
        req.not_after = T0.plus(thirty_days()).plus(millisecond());
        assert_eq!(
            issue_node_certificate(&world.enrolment_key, &world.enrolment_cert, req).unwrap_err(),
            CertificateError::LifetimeTooLong
        );
    }

    #[test]
    fn a_node_certificate_cannot_stay_valid_for_longer_than_a_lifetime_after_its_date() {
        // The holder of an enrolment key that has expired dates a node
        // certificate into the key's window, lets its own window open a month
        // later and end a month after that. The window is within the limit,
        // and so is the lead time, and the enrolment key was in force on the
        // date. Together the certificate verified for about 60 days.
        let world = chain_world();
        let issued_at = T0.plus(HOUR);
        let thirty = thirty_days();
        let node = certificate(
            WorkingKeyClass::NodeAudit,
            &world.node_key.public_key(),
            issued_at,
            issued_at.plus(thirty),
            issued_at.plus(thirty).plus(thirty),
        );
        let chain = forged_chain(&world, &node);
        for as_of in [issued_at.plus(thirty), issued_at.plus(days(59))] {
            assert_eq!(
                verify_node_chain(&chain, &world.roots, as_of).unwrap_err(),
                CertificateError::ValidTooLongAfterIssue,
                "{as_of:?}"
            );
        }

        // The limit is one lifetime from the date, whatever the lead time:
        // exactly that is accepted, one millisecond more is not.
        let opens = issued_at.plus(days(10));
        let at_limit = certificate(
            WorkingKeyClass::NodeAudit,
            &world.node_key.public_key(),
            issued_at,
            opens,
            issued_at.plus(thirty),
        );
        assert!(verify_node_chain(&forged_chain(&world, &at_limit), &world.roots, opens).is_ok());
        let over = certificate(
            WorkingKeyClass::NodeAudit,
            &world.node_key.public_key(),
            issued_at,
            opens,
            issued_at.plus(thirty).plus(millisecond()),
        );
        assert_eq!(
            verify_node_chain(&forged_chain(&world, &over), &world.roots, opens).unwrap_err(),
            CertificateError::ValidTooLongAfterIssue
        );
        // The issuing function holds itself to the same rule.
        let mut request = node_request(&world, issued_at);
        request.not_before = opens;
        request.not_after = issued_at.plus(thirty).plus(millisecond());
        assert_eq!(
            issue_node_certificate(&world.enrolment_key, &world.enrolment_cert, request)
                .unwrap_err(),
            CertificateError::ValidTooLongAfterIssue
        );
    }

    #[test]
    fn a_node_that_enrols_at_start_up_still_gets_the_whole_thirty_days() {
        // The window opens when the certificate is issued, the normal case.
        let world = chain_world();
        let issued_at = T0.plus(HOUR);
        let chain = issue_node_certificate(
            &world.enrolment_key,
            &world.enrolment_cert,
            node_request(&world, issued_at),
        )
        .unwrap();
        let last = issued_at.plus(thirty_days()).minus(millisecond());
        assert!(verify_node_chain(&chain, &world.roots, issued_at).is_ok());
        assert!(verify_node_chain(&chain, &world.roots, last).is_ok());
    }

    #[test]
    fn a_root_certified_key_may_still_be_published_ahead_of_its_use() {
        // The rule above is for node audit keys. A key that a root certifies
        // lives for hours, and it is issued ahead of its window on purpose:
        // twelve hours of lead and twelve of window is 24 hours from its date.
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let opens = T0.plus(twelve_hours());
        let ahead = certificate(
            class,
            &key.public_key(),
            T0,
            opens,
            opens.plus(twelve_hours()),
        );
        let envelope = store.forge(RootKeyClass::Issuer, &ahead);
        assert!(verify_key_certificate(&envelope, &roots, class, opens).is_ok());
    }

    #[test]
    fn the_last_certificate_a_root_signs_is_usable_for_almost_a_day_after_the_root_ends() {
        // The root has to be in force when it signs, and not afterwards. A
        // window is at most 12 hours and may open 12 hours after the date, so
        // a key certified in the last moment of a root is usable until 24
        // hours after the root ends, which is twice what a 12-hour window
        // suggests. This pins that bound: whoever retires a root plans for it,
        // and revokes the working keys when it cannot wait.
        let store = Store::new();
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let root_ends = T0.plus(HOUR);
        let mut retired = store.certifying_roots();
        retired[0].not_after = root_ends;
        let roots = load(&document(KeyCustody::Evaluation, retired, Vec::new()));

        let issued_at = root_ends.minus(millisecond());
        let opens = issued_at.plus(twelve_hours());
        let closes = opens.plus(twelve_hours());
        let cert = certificate(class, &key.public_key(), issued_at, opens, closes);
        let envelope = store.forge(RootKeyClass::Issuer, &cert);

        let last_moment = closes.minus(millisecond());
        assert!(last_moment.since(root_ends) > twelve_hours());
        assert!(last_moment.since(root_ends) < days(1));
        assert!(verify_key_certificate(&envelope, &roots, class, last_moment).is_ok());
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, closes).unwrap_err(),
            CertificateError::Expired
        );
    }

    #[test]
    fn a_node_certificate_must_say_it_is_one() {
        let world = chain_world();
        let mut node = node_cert(&world, T0, T0.plus(DAY));
        node.class = WorkingKeyClass::TokenSigning;
        assert_eq!(
            verify_node_chain(&forged_chain(&world, &node), &world.roots, T0).unwrap_err(),
            CertificateError::WrongClass
        );
    }

    #[test]
    fn a_node_in_another_trust_domain_is_refused() {
        let world = chain_world();
        let mut node = node_cert(&world, T0, T0.plus(DAY));
        node.subject = SpiffeId::parse("spiffe://other.example/ns/a/sa/node").unwrap();
        assert_eq!(
            verify_node_chain(&forged_chain(&world, &node), &world.roots, T0).unwrap_err(),
            CertificateError::TrustDomain
        );
    }

    #[test]
    fn a_node_chain_with_an_unrelated_enrolment_certificate_cannot_be_issued() {
        let world = chain_world();
        let other_key = working_key();
        assert_eq!(
            issue_node_certificate(&other_key, &world.enrolment_cert, node_request(&world, T0))
                .unwrap_err(),
            CertificateError::EnrolmentKeyMismatch
        );
        // A certificate of another class is not an enrolment certificate.
        let token_key = working_key();
        let token_cert = issue(
            &world.store,
            RootKeyClass::Issuer,
            WorkingKeyClass::TokenSigning,
            &token_key,
        );
        assert_eq!(
            issue_node_certificate(&token_key, &token_cert, node_request(&world, T0)).unwrap_err(),
            CertificateError::WrongClass
        );
        // Neither is a statement of another kind.
        let mut relabelled = world.enrolment_cert.clone();
        relabelled.payload_type = payload_type::POLICY_BUNDLE.to_owned();
        assert_eq!(
            issue_node_certificate(&world.enrolment_key, &relabelled, node_request(&world, T0))
                .unwrap_err(),
            CertificateError::PayloadType
        );
    }

    #[test]
    fn node_chain_custody_is_the_weakest_link() {
        let store = Store::new();
        let hardware = HardwareManager(&store.store);
        let enrolment_key = working_key();
        let node_key = working_key();
        let caller = store.caller(RootKeyClass::Enrolment);
        let hardware_enrolment = issue_key_certificate(
            &hardware,
            RootKeyClass::Enrolment,
            &caller,
            request(WorkingKeyClass::EnrolmentSigning, &enrolment_key, T0),
        )
        .unwrap();
        let software_enrolment = issue_key_certificate(
            &store.store,
            RootKeyClass::Enrolment,
            &caller,
            request(WorkingKeyClass::EnrolmentSigning, &enrolment_key, T0),
        )
        .unwrap();
        let req = || NodeCertificateRequest {
            key: node_key.public_key(),
            subject: spiffe("node-7"),
            pod_uid: None,
            issued_at: T0,
            not_before: T0,
            not_after: T0.plus(DAY),
        };
        let hardware_chain =
            issue_node_certificate(&enrolment_key, &hardware_enrolment, req()).unwrap();
        let software_chain =
            issue_node_certificate(&enrolment_key, &software_enrolment, req()).unwrap();

        // The issuer writes the custody of the enrolment certificate it
        // descends from, and never a better one.
        assert_eq!(
            payload_of(&hardware_chain.node_certificate).custody,
            KeyCustody::Hardware
        );
        assert_eq!(
            payload_of(&software_chain.node_certificate).custody,
            KeyCustody::Evaluation
        );

        let hardware_roots = pinned(&store, KeyCustody::Hardware);
        let evaluation_roots = pinned(&store, KeyCustody::Evaluation);
        let custody = |chain: &NodeChain, roots: &TrustRoots| {
            verify_node_chain(chain, roots, T0).unwrap().custody()
        };
        assert_eq!(
            custody(&hardware_chain, &hardware_roots),
            KeyCustody::Hardware
        );
        assert_eq!(
            custody(&hardware_chain, &evaluation_roots),
            KeyCustody::Evaluation
        );
        assert_eq!(
            custody(&software_chain, &hardware_roots),
            KeyCustody::Evaluation
        );
        assert_eq!(
            custody(&software_chain, &evaluation_roots),
            KeyCustody::Evaluation
        );

        // A node certificate that claims hardware under a software
        // enrolment certificate is still evaluation.
        let mut lying = KeyCertificate {
            custody: KeyCustody::Hardware,
            ..certificate(
                WorkingKeyClass::NodeAudit,
                &node_key.public_key(),
                T0,
                T0,
                T0.plus(DAY),
            )
        };
        lying.subject = spiffe("node-7");
        let bytes = tatarus_canon::canonical_bytes_of(&lying).unwrap();
        let chain = NodeChain {
            enrolment_certificate: software_enrolment,
            node_certificate: dsse::sign(payload_type::KEY_CERTIFICATE, &bytes, &[&enrolment_key])
                .unwrap(),
        };
        assert_eq!(custody(&chain, &hardware_roots), KeyCustody::Evaluation);
    }

    #[test]
    fn a_node_chain_survives_a_trip_through_json() {
        let world = chain_world();
        let chain = issue_node_certificate(
            &world.enrolment_key,
            &world.enrolment_cert,
            node_request(&world, T0),
        )
        .unwrap();
        let bytes = tatarus_canon::canonical_bytes_of(&chain).unwrap();
        let back: NodeChain = tatarus_canon::parse_as(&bytes, &Limits::DEFAULT).unwrap();
        assert_eq!(back, chain);
        assert!(verify_node_chain(&back, &world.roots, T0).is_ok());
    }

    #[test]
    fn working_class_names_and_roots_are_fixed() {
        let names = [
            "token_signing",
            "revocation_entry",
            "freshness",
            "enrolment_signing",
            "node_audit",
        ];
        for (class, name) in WorkingKeyClass::ALL.into_iter().zip(names) {
            assert_eq!(class.as_str(), name);
            assert_eq!(serde_json::to_value(class).unwrap(), name);
        }
        assert_eq!(WorkingKeyClass::NodeAudit.max_lifetime(), thirty_days());
        assert_eq!(WorkingKeyClass::NodeAudit.certifying_root(), None);
    }
}
