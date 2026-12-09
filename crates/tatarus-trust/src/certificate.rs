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
//!
//! # Custody is attested before it is certified
//!
//! The custody a certificate states is not the key manager's word.
//! [`issue_key_certificate`] is given a [`CustodyAttestation`] and the pinned
//! trust roots, verifies the attestation under a root of the certifying class
//! that was in force at the time of issue, requires it to be about the root
//! that is about to sign, and writes the custody it proves, together with a
//! [`CustodyAttestationRef`] (the attestation's digest and attester). A
//! verifier reads the custody of a root-signed certificate as evaluation
//! unless the certificate names an attestation signed by a pinned root of its
//! certifying class in force when it was issued; a party that holds the
//! attestation checks it again with [`verify_custody_attestation`]. A node
//! audit certificate names none: its custody is bounded by the enrolment
//! certificate above it, and a [`NodeChain`] carries the attestation the
//! enrolment certificate names ([`NodeChain::custody_attestation`]), so that a
//! verifier that decides on custody can check it.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{EncodeError, Limits, canonical_bytes_of};
use tatarus_core::limits::{audit, keys};
use tatarus_core::{KeyCustody, KeyId, PodUid, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::dsse::{self, DsseError, Envelope};
use tatarus_crypto::random::random_array;
use tatarus_crypto::{
    CustodyAttestation, CustodyError, KeyHandle, KeyManagerError, PublicKey, RandomError,
    RootKeyClass, Signer, VerifiedCustody, sha256,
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
    /// The custody of the root that certified the key, as an attestation
    /// verified by the issuer proved it (for a node certificate, the custody
    /// of the enrolment certificate it descends from).
    pub custody: KeyCustody,
    /// The custody attestation the issuer verified before it wrote
    /// `custody`. [`issue_key_certificate`] always writes one and
    /// [`issue_node_certificate`] never does. A verifier reads the custody of
    /// a root-signed certificate as evaluation when this is absent (as it is
    /// in certificates issued before issuers demanded an attestation) or
    /// names an attester that is not a pinned root of the certifying class in
    /// force at `issued_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_attestation: Option<CustodyAttestationRef>,
    /// Names this issuance.
    pub serial: CertificateSerial,
}

/// The custody attestation on which an issuer wrote a certificate's custody,
/// named by its digest and its signer.
///
/// A certificate does not carry the attestation itself. A verifier of the
/// certificate needs to know only that the issuer held one signed by a root
/// it pins; a party that holds the attestation can check that it is the one
/// named, and check it again, with [`verify_custody_attestation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyAttestationRef {
    /// The SHA-256 of the attestation written as RFC 8785 canonical JSON.
    pub digest: Sha256Digest,
    /// The identifier of the root key that signed the attestation.
    pub attester: KeyId,
}

impl CustodyAttestationRef {
    /// The reference that names `attestation`.
    ///
    /// # Errors
    /// Returns [`EncodeError`] when the attestation cannot be written as
    /// canonical JSON.
    pub fn of(attestation: &CustodyAttestation) -> Result<Self, EncodeError> {
        Ok(Self {
            digest: sha256(&canonical_bytes_of(attestation)?),
            attester: attestation.attester.clone(),
        })
    }
}

/// What an issuer decides about a certificate. The schema, the custody and
/// the serial are not the caller's to choose: the issuing function writes
/// them, the custody from a verified attestation.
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
/// vouches for the key that signed it, and the custody attestation that
/// enrolment certificate names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeChain {
    /// The enrolment signing key's certificate, signed by an enrolment root.
    pub enrolment_certificate: Envelope,
    /// The node's audit key certificate, signed by the enrolment signing key.
    pub node_certificate: Envelope,
    /// The custody attestation the enrolment certificate names
    /// ([`KeyCertificate::custody_attestation`]), carried with the chain so
    /// that a verifier that decides on custody can check it with
    /// [`verify_custody_attestation`]. Nothing here has been checked:
    /// [`verify_node_chain`] does not read it, and a consumer that must decide
    /// on custody treats a chain without it, or with one that does not check,
    /// as evaluation custody.
    ///
    /// Absent from chains made before verifiers checked it. It is never
    /// written as `null`, and `null` is refused when read.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub custody_attestation: Option<CustodyAttestation>,
}

impl NodeChain {
    /// The chain carrying `attestation`, which should be the custody
    /// attestation its enrolment certificate names. The enrolment service
    /// hands a node its chain this way.
    #[must_use]
    pub fn with_custody_attestation(mut self, attestation: CustodyAttestation) -> Self {
        self.custody_attestation = Some(attestation);
        self
    }
}

/// Reads an optional member that is present: absent is `None` through
/// `#[serde(default)]`, and `null` is refused, so the member has one spelling.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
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
    /// A node audit certificate remains valid longer after its issue timestamp
    /// than its class lifetime allows (`CC-SWARM-002`).
    #[error("the certificate remains valid for longer after its issue than its class allows")]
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
    /// The custody attestation offered to the issuer is not signed by a root
    /// of the certifying class that the trust roots pin and that is in force
    /// at the time of issue.
    #[error("the custody attestation is not signed by a pinned root in force at the time of issue")]
    CustodyAttesterNotPinned,
    /// The custody attestation did not verify under the pinned root that it
    /// names: its signature does not cover what it claims (a forged custody
    /// class), or it had expired at the time of issue.
    #[error("the custody attestation was refused: {0}")]
    Custody(#[from] CustodyError),
    /// The custody attestation is about another key than the root that signs
    /// the certificate.
    #[error("the custody attestation is for another key than the signing root")]
    CustodyKeyMismatch,
    /// The certified key's chain names no custody attestation to check.
    #[error("the certificate names no custody attestation")]
    NoCustodyAttestation,
    /// The attestation offered is not the one the certificate names.
    #[error("the custody attestation is not the one the certificate names")]
    CustodyAttestationMismatch,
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
    issued_at: UnixMillis,
    not_before: UnixMillis,
    not_after: UnixMillis,
    custody: KeyCustody,
    serial: CertificateSerial,
    enrolment_serial: Option<CertificateSerial>,
    enrolment_key_id: Option<KeyId>,
    attestation: Option<AttestationAnchor>,
}

/// Where the custody of a certified key's chain was attested: the reference
/// its root-signed certificate (for a node key, the enrolment certificate)
/// carries, the pinned root that signed that certificate, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AttestationAnchor {
    reference: CustodyAttestationRef,
    root_class: RootKeyClass,
    root_key_id: KeyId,
    issued_at: UnixMillis,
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

    /// The time of issue authenticated by the certificate's issuer.
    #[must_use]
    pub fn issued_at(&self) -> UnixMillis {
        self.issued_at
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
    /// evaluation, and so does a root-signed certificate that names no custody
    /// attestation by a pinned root.
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.custody
    }

    /// The custody attestation the chain's root-signed certificate names (for
    /// a node audit key, the enrolment certificate's), where it names one by
    /// a pinned root. [`verify_custody_attestation`] checks an attestation
    /// against it.
    #[must_use]
    pub fn custody_attestation(&self) -> Option<&CustodyAttestationRef> {
        self.attestation.as_ref().map(|anchor| &anchor.reference)
    }

    /// The serial of the certificate.
    #[must_use]
    pub fn serial(&self) -> &CertificateSerial {
        &self.serial
    }

    /// For a [`WorkingKeyClass::NodeAudit`] key verified via [`verify_node_chain`],
    /// the serial of the middle-link enrolment certificate (`CC-SWARM-002`).
    #[must_use]
    pub fn enrolment_serial(&self) -> Option<&CertificateSerial> {
        self.enrolment_serial.as_ref()
    }

    /// For a [`WorkingKeyClass::NodeAudit`] key verified via [`verify_node_chain`],
    /// the key identifier of the middle-link enrolment signing key (`CC-SWARM-002`).
    #[must_use]
    pub fn enrolment_key_id(&self) -> Option<&KeyId> {
        self.enrolment_key_id.as_ref()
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
    // could open a month after its date and last another month (~60 days from
    // a time the thief chose). With it, `not_after - issued_at` is capped at
    // one class lifetime (`CC-SWARM-002`).
    //
    // Root-certified working keys live for hours and are intentionally
    // published ahead of their validity window, so this rule applies to
    // `WorkingKeyClass::NodeAudit` only.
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

fn certified(
    cert: KeyCertificate,
    custody: KeyCustody,
    attestation: Option<AttestationAnchor>,
    enrolment_serial: Option<CertificateSerial>,
    enrolment_key_id: Option<KeyId>,
) -> CertifiedKey {
    CertifiedKey {
        key: cert.key,
        class: cert.class,
        subject: cert.subject,
        pod_uid: cert.pod_uid,
        issued_at: cert.issued_at,
        not_before: cert.not_before,
        not_after: cert.not_after,
        custody,
        serial: cert.serial,
        enrolment_serial,
        enrolment_key_id,
        attestation,
    }
}

/// Checks a custody attestation the way an issuer must before it writes the
/// custody into a certificate that the root `signing_root` of `root_class`
/// signs at `at`.
///
/// The attestation must be signed by a root of `root_class` that `roots` pin
/// and that is in force at `at`, must verify under it at `at` (so a forged
/// class and an expired attestation are refused), and must be about
/// `signing_root`.
fn check_attestation(
    attestation: &CustodyAttestation,
    roots: &TrustRoots,
    root_class: RootKeyClass,
    signing_root: &KeyId,
    at: UnixMillis,
) -> Result<VerifiedCustody, CertificateError> {
    let attester = roots
        .root_of_class_by_key(root_class, &attestation.attester)
        .filter(|root| root.is_valid_at(at))
        .ok_or(CertificateError::CustodyAttesterNotPinned)?;
    let verified = attestation.verify(&attester.key, at)?;
    if verified.key_id() != signing_root {
        return Err(CertificateError::CustodyKeyMismatch);
    }
    Ok(verified)
}

/// Whether a root of `class` with this identifier is pinned and was in force
/// at `at`.
fn pinned_in_force(
    roots: &TrustRoots,
    class: RootKeyClass,
    key_id: &KeyId,
    at: UnixMillis,
) -> bool {
    roots
        .root_of_class_by_key(class, key_id)
        .is_some_and(|root| root.is_valid_at(at))
}

/// Signs a certificate for a working key with a root key of the key manager.
///
/// `keys` is the issuing workload's handle; the key manager checks its
/// identity against the access policy when it signs. `custody` is the key
/// manager's attestation of the custody of the root of class `root`, and
/// `roots` are the pinned trust roots the certificate is issued under. Before
/// anything is signed:
///
/// * the root that is about to sign must be a pinned root of class `root` in
///   force at `request.issued_at`;
/// * the attestation must be signed by a pinned root of that class in force
///   at `request.issued_at`, and verify under it at that time, so a custody
///   class its signature does not cover and an expired attestation are both
///   refused;
/// * the attestation must be about the root that is about to sign.
///
/// The custody written into the certificate is the one the attestation
/// proves, never the key manager's own report, and the certificate names the
/// attestation by digest and attester ([`CustodyAttestationRef`]). The serial
/// is drawn here. The caller chooses neither. The request is held to the same
/// rules a verifier applies, including the trust domain of `roots`, so a
/// mis-configured issuer learns at once instead of producing certificates
/// that every verifier refuses.
///
/// # Errors
/// Returns [`CertificateError::WrongRootClass`] when `root` may not certify
/// the requested class, [`CertificateError::NoRootInForce`] when the signing
/// root is not pinned and in force at the time of issue,
/// [`CertificateError::CustodyAttesterNotPinned`],
/// [`CertificateError::Custody`] or [`CertificateError::CustodyKeyMismatch`]
/// when the attestation does not prove the custody of the signing root, the
/// window and trust-domain errors of the verifier when the request breaks a
/// rule, [`CertificateError::KeyManager`] or [`CertificateError::Dsse`] when
/// the key manager refuses or is unavailable, and
/// [`CertificateError::Random`] when the random source fails.
pub fn issue_key_certificate(
    keys: &KeyHandle,
    root: RootKeyClass,
    custody: &CustodyAttestation,
    roots: &TrustRoots,
    request: CertificateRequest,
) -> Result<Envelope, CertificateError> {
    if request.class.certifying_root() != Some(root) {
        return Err(CertificateError::WrongRootClass);
    }
    let signer = keys.root_signer(root)?;
    let signing_root = signer.key_id();
    if !pinned_in_force(roots, root, &signing_root, request.issued_at) {
        return Err(CertificateError::NoRootInForce);
    }
    let verified = check_attestation(custody, roots, root, &signing_root, request.issued_at)?;
    let cert = KeyCertificate {
        schema: KEY_CERTIFICATE_SCHEMA.to_owned(),
        class: request.class,
        key: request.key,
        subject: request.subject,
        pod_uid: request.pod_uid,
        issued_at: request.issued_at,
        not_before: request.not_before,
        not_after: request.not_after,
        custody: verified.custody(),
        custody_attestation: Some(CustodyAttestationRef::of(custody)?),
        serial: CertificateSerial::random()?,
    };
    check_shape(&cert)?;
    check_trust_domain(&cert, roots)?;
    let payload = canonical_bytes_of(&cert)?;
    Ok(dsse::sign(
        payload_type::KEY_CERTIFICATE,
        &payload,
        &[&signer],
    )?)
}

/// Signs a node's audit key certificate with an enrolment signing key and
/// returns it together with the enrolment certificate. The chain carries no
/// custody attestation: the enrolment service adds the one its certificate
/// names with [`NodeChain::with_custody_attestation`].
///
/// The enrolment certificate is read here only to refuse a request that no
/// verifier would accept: it must be for `enrolment_key`, and it must have
/// been in force at `request.issued_at`. It is not verified; the verifier
/// does that against the pinned roots. The custody of the node certificate is
/// the enrolment certificate's, since a node key cannot be better protected
/// than the key that vouches for it, and the node certificate names no
/// custody attestation: the enrolment certificate's is the one that counts.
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
        custody_attestation: None,
        serial: CertificateSerial::random()?,
    };
    check_shape(&cert)?;
    let payload = canonical_bytes_of(&cert)?;
    let node_certificate = dsse::sign(payload_type::KEY_CERTIFICATE, &payload, &[enrolment_key])?;
    Ok(NodeChain {
        enrolment_certificate: enrolment_cert.clone(),
        node_certificate,
        custody_attestation: None,
    })
}

/// A root-signed certificate that verified, with the pinned root that signed
/// it while in force.
struct RootSigned {
    cert: KeyCertificate,
    root_class: RootKeyClass,
    root_key_id: KeyId,
}

impl RootSigned {
    /// The custody the certificate may claim, and where it was attested.
    ///
    /// That is the custody it states when it names a custody attestation
    /// whose attester is a pinned root of its certifying class in force when
    /// the certificate was issued, which is what an issuer that verified the
    /// attestation writes. Without one the custody is evaluation, whatever
    /// the certificate states.
    fn attested(&self, roots: &TrustRoots) -> (KeyCustody, Option<AttestationAnchor>) {
        match &self.cert.custody_attestation {
            Some(reference)
                if pinned_in_force(
                    roots,
                    self.root_class,
                    &reference.attester,
                    self.cert.issued_at,
                ) =>
            {
                let anchor = AttestationAnchor {
                    reference: reference.clone(),
                    root_class: self.root_class,
                    root_key_id: self.root_key_id.clone(),
                    issued_at: self.cert.issued_at,
                };
                (self.cert.custody, Some(anchor))
            }
            _ => (KeyCustody::Evaluation, None),
        }
    }
}

/// Checks everything about a root-signed certificate that does not depend on
/// the time of use: the type, the signature, the class, the shape, and that
/// the signing root was in force when the certificate was issued.
fn verify_root_signed(
    envelope: &Envelope,
    roots: &TrustRoots,
    expected_class: WorkingKeyClass,
) -> Result<RootSigned, CertificateError> {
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
    // still inside their (at most 12 hour) windows.
    let root_key_id = verified
        .signers()
        .iter()
        .find(|id| pinned_in_force(roots, root_class, id, cert.issued_at))
        .cloned()
        .ok_or(CertificateError::NoRootInForce)?;
    Ok(RootSigned {
        cert,
        root_class,
        root_key_id,
    })
}

/// Verifies a working key's certificate against the pinned roots.
///
/// `expected_class` is what the caller is about to use the key for. A
/// certificate for another class is refused even when it is otherwise
/// valid. The result is valid at `as_of` and says so only for that moment.
/// Its custody is evaluation unless the certificate names a custody
/// attestation by a pinned root (see [`KeyCertificate::custody_attestation`]),
/// and never stronger than the trust roots declare.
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
    let signed = verify_root_signed(envelope, roots, expected_class)?;
    check_window(&signed.cert, as_of)?;
    let (custody, anchor) = signed.attested(roots);
    let custody = custody.weakest(roots.custody());
    Ok(certified(signed.cert, custody, anchor, None, None))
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
///   enrolment certificate as its custody attestation allows (evaluation
///   when it names none by a pinned root), and the trust roots.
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
    let enrolment_key_id = enrolment.cert.key.key_id();
    let resolve = |id: &KeyId| (*id == enrolment_key_id).then(|| enrolment.cert.key.clone());
    let verified = dsse::verify(&chain.node_certificate, &resolve, MAX_CERTIFICATE_BYTES)?;

    let node: KeyCertificate = parse_canonical_exact(verified.payload(), &LIMITS)?;
    if node.class != WorkingKeyClass::NodeAudit {
        return Err(CertificateError::WrongClass);
    }
    check_shape(&node)?;
    check_trust_domain(&node, roots)?;

    // The enrolment key signed the node certificate at `node.issued_at`, so
    // that is the moment its certificate has to cover.
    check_window(&enrolment.cert, node.issued_at)
        .map_err(|_| CertificateError::EnrolmentNotInForce)?;
    check_window(&node, as_of)?;

    let (enrolment_custody, anchor) = enrolment.attested(roots);
    let custody = node
        .custody
        .weakest(enrolment_custody)
        .weakest(roots.custody());
    Ok(certified(
        node,
        custody,
        anchor,
        Some(enrolment.cert.serial),
        Some(enrolment_key_id),
    ))
}

/// Checks `attestation` again, as the issuer checked it, against the custody
/// attestation that a certified key's chain names, and returns the custody it
/// proves.
///
/// The attestation must be the one the certificate names (its digest), be
/// signed by a root of the certifying class that `roots` pin and that was in
/// force when the certificate was issued, verify at that time, and be about
/// the root that signed the certificate. For a node audit key the
/// certificate in question is the enrolment certificate above it. The
/// custody returned is never stronger than [`CertifiedKey::custody`]: where
/// the chain or the trust roots are evaluation, so is the result.
///
/// This is how a consumer that must decide on custody obtains a
/// [`VerifiedCustody`] that rests on a checked attestation rather than on the
/// certificate's word.
///
/// # Errors
/// Returns [`CertificateError::NoCustodyAttestation`] when the chain names
/// none, [`CertificateError::CustodyAttestationMismatch`] when `attestation`
/// is not the one it names, [`CertificateError::Encode`] when the attestation
/// cannot be written as canonical JSON, and the attestation errors of
/// [`issue_key_certificate`] when it no longer verifies under `roots`.
pub fn verify_custody_attestation(
    certified: &CertifiedKey,
    attestation: &CustodyAttestation,
    roots: &TrustRoots,
) -> Result<VerifiedCustody, CertificateError> {
    let anchor = certified
        .attestation
        .as_ref()
        .ok_or(CertificateError::NoCustodyAttestation)?;
    if CustodyAttestationRef::of(attestation)? != anchor.reference {
        return Err(CertificateError::CustodyAttestationMismatch);
    }
    let verified = check_attestation(
        attestation,
        roots,
        anchor.root_class,
        &anchor.root_key_id,
        anchor.issued_at,
    )?;
    // The attestation cannot raise what the chain and the roots allow.
    if verified.custody().weakest(certified.custody) == verified.custody() {
        Ok(verified)
    } else {
        Ok(VerifiedCustody::unattested(verified.key_id().clone()))
    }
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
        store.pinned(custody)
    }

    /// Issues under `store`'s roots with its own handle and attestation for
    /// `root`, which is how an evaluation deployment issues.
    fn issue_request(
        store: &Store,
        root: RootKeyClass,
        request: CertificateRequest,
    ) -> Result<Envelope, CertificateError> {
        issue_key_certificate(
            &store.handle(root),
            root,
            &store.attest(root),
            &pinned(store, KeyCustody::Evaluation),
            request,
        )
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
        issue_request(store, root, request(class, key, T0)).unwrap()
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
        let envelope = issue_request(&store, RootKeyClass::Issuer, req).unwrap();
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
                let result = issue_request(&store, root, request(class, &key, T0));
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
            let result = issue_request(
                &store,
                root,
                request(WorkingKeyClass::TokenSigning, &key, T0),
            );
            assert_eq!(result.unwrap_err(), CertificateError::WrongRootClass);
        }
    }

    #[test]
    fn the_key_manager_decides_who_may_sign() {
        let store = Store::new();
        let key = working_key();
        // The freshness workload may not use the issuer root. It holds the
        // issuer workload's attestation, which is public, and that is not
        // enough: the key manager refuses to sign for it.
        let result = issue_key_certificate(
            &store.handle(RootKeyClass::Freshness),
            RootKeyClass::Issuer,
            &store.attest(RootKeyClass::Issuer),
            &pinned(&store, KeyCustody::Evaluation),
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
        let envelope = issue_request(&store, RootKeyClass::Issuer, req).unwrap();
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
                issue_request(&store, root, req).unwrap_err(),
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
        let handle = store.handle(RootKeyClass::Issuer);
        let signer = handle.root_signer(RootKeyClass::Issuer).unwrap();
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
        let handle = store.handle(RootKeyClass::Issuer);
        let signer = handle.root_signer(RootKeyClass::Issuer).unwrap();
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
        let handle = store.handle(RootKeyClass::Issuer);
        let signer = handle.root_signer(RootKeyClass::Issuer).unwrap();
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
        let handle = store.handle(RootKeyClass::Issuer);
        let signer = handle.root_signer(RootKeyClass::Issuer).unwrap();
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
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let by_hardware = issue_key_certificate(
            &store.hardware_handle(RootKeyClass::Issuer),
            RootKeyClass::Issuer,
            &store.attest_hardware(RootKeyClass::Issuer),
            &pinned(&store, KeyCustody::Hardware),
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

    // -- Custody attestation at issue ------------------------------------

    #[test]
    fn a_forged_hardware_claim_cannot_get_a_hardware_certificate() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Hardware);
        let key = working_key();
        let root = RootKeyClass::Issuer;
        let class = WorkingKeyClass::TokenSigning;
        let issue_with = |keys: &KeyHandle, attestation: &CustodyAttestation| {
            issue_key_certificate(keys, root, attestation, &roots, request(class, &key, T0))
        };

        // The store's own attestation, with its class rewritten to hardware.
        // Whatever the key manager says of itself, the signature covers
        // evaluation and nothing else.
        let mut rewritten = store.attest(root);
        assert_eq!(rewritten.custody, KeyCustody::Evaluation);
        rewritten.custody = KeyCustody::Hardware;
        for keys in [store.handle(root), store.hardware_handle(root)] {
            assert_eq!(
                issue_with(&keys, &rewritten).unwrap_err(),
                CertificateError::Custody(CustodyError::BadSignature)
            );
        }

        // A genuine hardware attestation, by a root of another deployment.
        let other = Store::new();
        let foreign = other.attest_hardware(root);
        assert_eq!(foreign.custody, KeyCustody::Hardware);
        assert_eq!(
            issue_with(&store.hardware_handle(root), &foreign).unwrap_err(),
            CertificateError::CustodyAttesterNotPinned
        );
        // The same, relabelled as the pinned root's own: the signature is
        // not the pinned root's.
        let mut relabelled = foreign;
        relabelled.attester = store.handle(root).root_public_key(root).unwrap().key_id();
        relabelled.key_id = relabelled.attester.clone();
        assert_eq!(
            issue_with(&store.hardware_handle(root), &relabelled).unwrap_err(),
            CertificateError::Custody(CustodyError::BadSignature)
        );

        // A genuine hardware attestation by a pinned root of another class:
        // the revocation root does not vouch for the issuer root.
        let revocation = store.attest_hardware(RootKeyClass::Revocation);
        assert_eq!(
            issue_with(&store.hardware_handle(root), &revocation).unwrap_err(),
            CertificateError::CustodyAttesterNotPinned
        );
    }

    #[test]
    fn an_evaluation_attestation_yields_an_evaluation_certificate() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Hardware);
        let key = working_key();
        let root = RootKeyClass::Issuer;
        let class = WorkingKeyClass::TokenSigning;

        // A key manager that reports hardware, offering the evaluation
        // attestation the software store signs: the certificate says what
        // the attestation proves.
        let keys = store.hardware_handle(root);
        assert_eq!(keys.custody(), KeyCustody::Hardware);
        let evaluation = store.attest(root);
        let envelope =
            issue_key_certificate(&keys, root, &evaluation, &roots, request(class, &key, T0))
                .unwrap();
        let cert = payload_of(&envelope);
        assert_eq!(cert.custody, KeyCustody::Evaluation);
        assert_eq!(
            cert.custody_attestation,
            Some(CustodyAttestationRef::of(&evaluation).unwrap())
        );
        let certified = verify_key_certificate(&envelope, &roots, class, T0).unwrap();
        assert_eq!(certified.custody(), KeyCustody::Evaluation);

        // The hardware attestation of the same root, under the same roots,
        // gives a hardware certificate.
        let hardware = store.attest_hardware(root);
        let envelope =
            issue_key_certificate(&keys, root, &hardware, &roots, request(class, &key, T0))
                .unwrap();
        assert_eq!(payload_of(&envelope).custody, KeyCustody::Hardware);
        assert_eq!(
            verify_key_certificate(&envelope, &roots, class, T0)
                .unwrap()
                .custody(),
            KeyCustody::Hardware
        );
    }

    #[test]
    fn an_attestation_for_another_key_than_the_signing_root_is_refused() {
        let store = Store::new();
        let next = Store::new();
        let root = RootKeyClass::Enrolment;
        // The next enrolment root is pinned beside the current one, as it is
        // while one replaces the other.
        let mut both = store.certifying_roots();
        both.push(next.root(root, T0, T0.plus(days(100))));
        let roots = load(&document(KeyCustody::Hardware, both, Vec::new()));
        let key = working_key();
        let req = || request(WorkingKeyClass::EnrolmentSigning, &key, T0);
        let keys = store.hardware_handle(root);

        // The next root's attestation is genuine and by a pinned root of the
        // class, and it is about the next root, not the one that signs.
        let theirs = next.attest_hardware(root);
        assert!(
            theirs
                .verify(&next.handle(root).root_public_key(root).unwrap(), T0)
                .is_ok()
        );
        assert_eq!(
            issue_key_certificate(&keys, root, &theirs, &roots, req()).unwrap_err(),
            CertificateError::CustodyKeyMismatch
        );

        // The signing root attesting the custody of another key.
        let signing = keys.root_public_key(root).unwrap();
        let other = next.handle(root).root_public_key(root).unwrap().key_id();
        let until = attested_until();
        let message = CustodyAttestation::signed_message(KeyCustody::Hardware, &other, until);
        let about_another = CustodyAttestation {
            custody: KeyCustody::Hardware,
            key_id: other,
            not_after: until,
            attester: signing.key_id(),
            signature: keys.sign_with_root(root, &message).unwrap(),
        };
        assert!(about_another.verify(&signing, T0).is_ok());
        assert_eq!(
            issue_key_certificate(&keys, root, &about_another, &roots, req()).unwrap_err(),
            CertificateError::CustodyKeyMismatch
        );

        // With an attestation of its own custody, the signing root issues.
        let own = store.attest_hardware(root);
        assert!(issue_key_certificate(&keys, root, &own, &roots, req()).is_ok());
    }

    #[test]
    fn an_expired_attestation_is_refused() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Hardware);
        let root = RootKeyClass::Issuer;
        let keys = store.hardware_handle(root);
        let key = working_key();
        let issued_at = T0.plus(HOUR);
        let req = || request(WorkingKeyClass::TokenSigning, &key, issued_at);

        for not_after in [issued_at, T0] {
            let lapsed = keys.attest_custody(root, not_after).unwrap();
            assert_eq!(
                issue_key_certificate(&keys, root, &lapsed, &roots, req()).unwrap_err(),
                CertificateError::Custody(CustodyError::Expired),
                "{not_after:?}"
            );
        }
        // An attestation that lapses one millisecond after the time of issue
        // still holds at it.
        let last = keys
            .attest_custody(root, issued_at.plus(millisecond()))
            .unwrap();
        let envelope = issue_key_certificate(&keys, root, &last, &roots, req()).unwrap();
        assert_eq!(payload_of(&envelope).custody, KeyCustody::Hardware);
    }

    #[test]
    fn the_issuer_signs_only_with_a_pinned_root_in_force_for_a_workload_of_its_domain() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let root = RootKeyClass::Issuer;
        let class = WorkingKeyClass::TokenSigning;
        let key = working_key();

        // Another deployment's key manager, with its own genuine attestation:
        // its root is not one these roots pin.
        let other = Store::new();
        assert_eq!(
            issue_key_certificate(
                &other.handle(root),
                root,
                &other.attest(root),
                &roots,
                request(class, &key, T0)
            )
            .unwrap_err(),
            CertificateError::NoRootInForce
        );

        // The pinned root, before it comes into force.
        let mut later = store.certifying_roots();
        later[0].not_before = T0.plus(HOUR);
        let later = load(&document(KeyCustody::Evaluation, later, Vec::new()));
        assert_eq!(
            issue_key_certificate(
                &store.handle(root),
                root,
                &store.attest(root),
                &later,
                request(class, &key, T0)
            )
            .unwrap_err(),
            CertificateError::NoRootInForce
        );

        // An attestation by a pinned root of the class that is not yet in
        // force, about the root that signs.
        let next = Store::new();
        let mut with_next = store.certifying_roots();
        with_next.push(next.root(root, T0.plus(HOUR), T0.plus(days(100))));
        let with_next = load(&document(KeyCustody::Evaluation, with_next, Vec::new()));
        let signing = store.handle(root).root_public_key(root).unwrap().key_id();
        let next_keys = next.handle(root);
        let until = attested_until();
        let early = CustodyAttestation {
            custody: KeyCustody::Evaluation,
            key_id: signing.clone(),
            not_after: until,
            attester: next_keys.root_public_key(root).unwrap().key_id(),
            signature: next_keys
                .sign_with_root(
                    root,
                    &CustodyAttestation::signed_message(KeyCustody::Evaluation, &signing, until),
                )
                .unwrap(),
        };
        assert_eq!(
            issue_key_certificate(
                &store.handle(root),
                root,
                &early,
                &with_next,
                request(class, &key, T0)
            )
            .unwrap_err(),
            CertificateError::CustodyAttesterNotPinned
        );

        // A workload outside the trust domain of the roots.
        let mut foreign = request(class, &key, T0);
        foreign.subject = SpiffeId::parse("spiffe://other.example/ns/a/sa/b").unwrap();
        assert_eq!(
            issue_request(&store, root, foreign).unwrap_err(),
            CertificateError::TrustDomain
        );
    }

    #[test]
    fn a_certificate_that_names_no_attestation_by_a_pinned_root_is_evaluation() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Hardware);
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let root = RootKeyClass::Issuer;
        let custody = |cert: &KeyCertificate| {
            verify_key_certificate(&store.forge(root, cert), &roots, class, T0)
                .unwrap()
                .custody()
        };
        let mut cert = certificate(class, &key.public_key(), T0, T0, T0.plus(HOUR));
        cert.custody = KeyCustody::Hardware;

        // What an issuer wrote before it demanded an attestation.
        assert_eq!(custody(&cert), KeyCustody::Evaluation);
        // An attestation by a pinned root of another class, or by a root of
        // another deployment.
        for attestation in [
            store.attest_hardware(RootKeyClass::Revocation),
            Store::new().attest_hardware(root),
        ] {
            cert.custody_attestation = Some(CustodyAttestationRef::of(&attestation).unwrap());
            assert_eq!(custody(&cert), KeyCustody::Evaluation);
        }
        // By the pinned issuer root: the certificate's custody stands.
        let own = store.attest_hardware(root);
        cert.custody_attestation = Some(CustodyAttestationRef::of(&own).unwrap());
        assert_eq!(custody(&cert), KeyCustody::Hardware);

        // A node chain under an enrolment certificate that names none is
        // evaluation, whatever the node certificate copies from it.
        let enrolment_key = working_key();
        let mut enrolment = certificate(
            WorkingKeyClass::EnrolmentSigning,
            &enrolment_key.public_key(),
            T0,
            T0,
            T0.plus(HOUR),
        );
        enrolment.custody = KeyCustody::Hardware;
        let chain = issue_node_certificate(
            &enrolment_key,
            &store.forge(RootKeyClass::Enrolment, &enrolment),
            NodeCertificateRequest {
                key: working_key().public_key(),
                subject: spiffe("node-7"),
                pod_uid: None,
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(DAY),
            },
        )
        .unwrap();
        assert_eq!(
            payload_of(&chain.node_certificate).custody,
            KeyCustody::Hardware
        );
        let node = verify_node_chain(&chain, &roots, T0).unwrap();
        assert_eq!(node.custody(), KeyCustody::Evaluation);
        assert_eq!(node.custody_attestation(), None);
    }

    #[test]
    fn the_attestation_a_certificate_names_can_be_checked_again() {
        let store = Store::new();
        let hardware_roots = pinned(&store, KeyCustody::Hardware);
        let evaluation_roots = pinned(&store, KeyCustody::Evaluation);
        let root = RootKeyClass::Enrolment;
        let class = WorkingKeyClass::EnrolmentSigning;
        let attestation = store.attest_hardware(root);
        let enrolment_key = working_key();
        let enrolment_cert = issue_key_certificate(
            &store.hardware_handle(root),
            root,
            &attestation,
            &hardware_roots,
            request(class, &enrolment_key, T0),
        )
        .unwrap();
        let certified =
            verify_key_certificate(&enrolment_cert, &hardware_roots, class, T0).unwrap();
        let reference = CustodyAttestationRef::of(&attestation).unwrap();
        assert_eq!(certified.custody_attestation(), Some(&reference));
        assert_eq!(reference.attester, attestation.attester);

        let verified =
            verify_custody_attestation(&certified, &attestation, &hardware_roots).unwrap();
        assert_eq!(verified.custody(), KeyCustody::Hardware);
        assert!(verified.permits_high_impact());
        assert_eq!(
            verified.key_id(),
            &store.handle(root).root_public_key(root).unwrap().key_id()
        );
        assert_eq!(verified.not_after(), Some(attested_until()));

        // A node key under that enrolment certificate names the same
        // attestation, and it checks again for the node key.
        let chain = issue_node_certificate(
            &enrolment_key,
            &enrolment_cert,
            NodeCertificateRequest {
                key: working_key().public_key(),
                subject: spiffe("node-7"),
                pod_uid: None,
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(DAY),
            },
        )
        .unwrap();
        assert_eq!(
            payload_of(&chain.node_certificate).custody_attestation,
            None
        );
        let node = verify_node_chain(&chain, &hardware_roots, T0.plus(HOUR)).unwrap();
        assert_eq!(node.custody(), KeyCustody::Hardware);
        assert_eq!(node.custody_attestation(), Some(&reference));
        assert!(
            verify_custody_attestation(&node, &attestation, &hardware_roots)
                .unwrap()
                .permits_high_impact()
        );

        // Another attestation, as good as the first, is not the one named.
        let another = store.attest_hardware(root);
        assert_eq!(
            verify_custody_attestation(&node, &another, &hardware_roots).unwrap_err(),
            CertificateError::CustodyAttestationMismatch
        );
        // Neither is the named one with its class rewritten.
        let mut rewritten = attestation.clone();
        rewritten.custody = KeyCustody::Evaluation;
        assert_eq!(
            verify_custody_attestation(&node, &rewritten, &hardware_roots).unwrap_err(),
            CertificateError::CustodyAttestationMismatch
        );

        // Under roots that declare evaluation, the attestation does not raise
        // the chain.
        let under_evaluation = verify_node_chain(&chain, &evaluation_roots, T0).unwrap();
        assert_eq!(under_evaluation.custody(), KeyCustody::Evaluation);
        let checked =
            verify_custody_attestation(&under_evaluation, &attestation, &evaluation_roots).unwrap();
        assert_eq!(checked.custody(), KeyCustody::Evaluation);
        assert!(!checked.permits_high_impact());

        // Under roots that no longer pin the attester, it does not check.
        let moved = pinned(&Store::new(), KeyCustody::Hardware);
        assert_eq!(
            verify_custody_attestation(&certified, &attestation, &moved).unwrap_err(),
            CertificateError::CustodyAttesterNotPinned
        );

        // A certificate that names none has nothing to check.
        let mut legacy = certificate(class, &enrolment_key.public_key(), T0, T0, T0.plus(HOUR));
        legacy.custody = KeyCustody::Hardware;
        let legacy =
            verify_key_certificate(&store.forge(root, &legacy), &hardware_roots, class, T0)
                .unwrap();
        assert_eq!(legacy.custody_attestation(), None);
        assert_eq!(
            verify_custody_attestation(&legacy, &attestation, &hardware_roots).unwrap_err(),
            CertificateError::NoCustodyAttestation
        );
    }

    /// A node chain carries the attestation its enrolment certificate names,
    /// in one spelling, and carrying it changes nothing `verify_node_chain`
    /// decides: the custody decision on it is the consumer's, through
    /// `verify_custody_attestation`.
    #[test]
    fn a_node_chain_carries_its_custody_attestation_in_one_spelling() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Hardware);
        let root = RootKeyClass::Enrolment;
        let attestation = store.attest_hardware(root);
        let enrolment_key = working_key();
        let enrolment_cert = issue_key_certificate(
            &store.hardware_handle(root),
            root,
            &attestation,
            &roots,
            request(WorkingKeyClass::EnrolmentSigning, &enrolment_key, T0),
        )
        .unwrap();
        let bare = issue_node_certificate(
            &enrolment_key,
            &enrolment_cert,
            NodeCertificateRequest {
                key: working_key().public_key(),
                subject: spiffe("node-7"),
                pod_uid: None,
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(DAY),
            },
        )
        .unwrap();
        assert_eq!(bare.custody_attestation, None);
        let limits = Limits::DEFAULT;
        let read = |json: &serde_json::Value| {
            let bytes = to_canonical_bytes(&tatarus_canon::from_serde_json(json).unwrap());
            tatarus_canon::parse_as::<NodeChain>(&bytes, &limits)
        };

        // A chain made before verifiers checked custody has no member, and
        // reads back as one that carries none.
        let json = serde_json::to_value(&bare).unwrap();
        assert!(json.get("custody_attestation").is_none());
        assert_eq!(read(&json).unwrap(), bare);

        let carried = bare.clone().with_custody_attestation(attestation.clone());
        let json = serde_json::to_value(&carried).unwrap();
        assert_eq!(read(&json).unwrap(), carried);
        assert_eq!(
            verify_node_chain(&carried, &roots, T0).unwrap(),
            verify_node_chain(&bare, &roots, T0).unwrap()
        );
        let certified = verify_node_chain(&carried, &roots, T0).unwrap();
        let carried_attestation = carried.custody_attestation.as_ref().unwrap();
        assert!(
            verify_custody_attestation(&certified, carried_attestation, &roots)
                .unwrap()
                .permits_high_impact()
        );

        // `null` is not a second spelling of "none".
        let mut null = serde_json::to_value(&bare).unwrap();
        null["custody_attestation"] = serde_json::Value::Null;
        assert!(read(&null).is_err());
        // The member is an attestation with exactly its members.
        let mut extra = json.clone();
        extra["custody_attestation"]["extra"] = true.into();
        assert!(read(&extra).is_err());
        let mut missing = json;
        missing["custody_attestation"]
            .as_object_mut()
            .unwrap()
            .remove("signature");
        assert!(read(&missing).is_err());
    }

    #[test]
    fn a_certificate_names_its_custody_attestation_in_one_spelling() {
        let store = Store::new();
        let roots = pinned(&store, KeyCustody::Evaluation);
        let key = working_key();
        let class = WorkingKeyClass::TokenSigning;
        let root = RootKeyClass::Issuer;
        let envelope = issue(&store, root, class, &key);
        let json: serde_json::Value = serde_json::from_slice(&envelope.payload).unwrap();
        let reference = json["custody_attestation"].as_object().unwrap();
        assert_eq!(reference.len(), 2);
        assert_eq!(
            reference["attester"],
            store
                .handle(root)
                .root_public_key(root)
                .unwrap()
                .key_id()
                .as_str()
        );
        assert!(reference["digest"].is_string());

        let handle = store.handle(root);
        let signer = handle.root_signer(root).unwrap();
        let sign = |json: &serde_json::Value| {
            let bytes = to_canonical_bytes(&tatarus_canon::from_serde_json(json).unwrap());
            dsse::sign(payload_type::KEY_CERTIFICATE, &bytes, &[&signer]).unwrap()
        };
        // `null` reads as an absent reference, so it is a second spelling.
        let mut cert = certificate(class, &key.public_key(), T0, T0, T0.plus(HOUR));
        let mut json = serde_json::to_value(&cert).unwrap();
        json["custody_attestation"] = serde_json::Value::Null;
        assert_eq!(
            verify_key_certificate(&sign(&json), &roots, class, T0).unwrap_err(),
            CertificateError::Payload(PayloadError::NotCanonical)
        );
        // A reference has exactly its two members.
        cert.custody_attestation = Some(CustodyAttestationRef::of(&store.attest(root)).unwrap());
        let mut json = serde_json::to_value(&cert).unwrap();
        assert!(verify_key_certificate(&sign(&json), &roots, class, T0).is_ok());
        json["custody_attestation"]["custody"] = "hardware".into();
        assert!(matches!(
            verify_key_certificate(&sign(&json), &roots, class, T0),
            Err(CertificateError::Payload(PayloadError::Decode(_)))
        ));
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
            custody_attestation: None,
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
            custody_attestation: None,
        };
        assert!(matches!(
            verify_node_chain(&chain, &world.roots, T0),
            Err(CertificateError::Dsse(_))
        ));
        // In the slot of the enrolment certificate, claiming to be one.
        let chain = NodeChain {
            enrolment_certificate: by_root.clone(),
            node_certificate: by_root,
            custody_attestation: None,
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
            custody_attestation: None,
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
            custody_attestation: None,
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
            custody_attestation: None,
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
            custody_attestation: None,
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

        let opens = issued_at.plus(days(10));
        let at_limit = certificate(
            WorkingKeyClass::NodeAudit,
            &world.node_key.public_key(),
            issued_at,
            opens,
            issued_at.plus(thirty),
        );
        let verified = verify_node_chain(&forged_chain(&world, &at_limit), &world.roots, opens)
            .expect("node certificate at exact lifetime after issue must verify");
        assert!(verified.enrolment_serial().is_some());
        assert_eq!(
            verified.enrolment_key_id(),
            Some(&world.enrolment_key.public_key().key_id())
        );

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
        let certified = verify_key_certificate(&envelope, &roots, class, opens).unwrap();
        assert!(certified.enrolment_serial().is_none());
        assert!(certified.enrolment_key_id().is_none());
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
        let enrolment_key = working_key();
        let node_key = working_key();
        let hardware_enrolment = issue_key_certificate(
            &store.hardware_handle(RootKeyClass::Enrolment),
            RootKeyClass::Enrolment,
            &store.attest_hardware(RootKeyClass::Enrolment),
            &pinned(&store, KeyCustody::Hardware),
            request(WorkingKeyClass::EnrolmentSigning, &enrolment_key, T0),
        )
        .unwrap();
        let software_enrolment = issue_request(
            &store,
            RootKeyClass::Enrolment,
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
            custody_attestation: None,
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
