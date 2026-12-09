//! SVID-attested per-node Ed25519 audit key enrolment (`OBS-068..071`).
//!
//! At start-up, an enforcement point or Engine node generates a fresh Ed25519 signing key in
//! memory and requests a [`NodeChain`] certificate from the Enrolment service. Enrolment enforces:
//!
//! - **Ed25519 requirement (`OBS-069`):** `audit_public_key.algorithm()` must be
//!   [`SignatureAlgorithm::Ed25519`].
//! - **SVID attestation (`OBS-070`):** The caller must present a verified, currently valid
//!   [`VerifiedSvidAttestation`] whose `spiffe_id` (and `pod_uid`, if bound) matches the requested
//!   node identity, plus cryptographic proof-of-possession signatures from **both** the SVID key
//!   and the fresh Ed25519 audit key over the canonical enrolment binding.
//! - **SVID key separation (`OBS-071`):** The SVID public key itself is **never** accepted as the
//!   node's audit key (`audit_public_key != svid_public_key`), ensuring receipts continue to verify
//!   across 1-hour X.509-SVID rotations for up to [`NODE_AUDIT_KEY_MAX_LIFE`].
//! - **Attested custody travels with the chain (CR-23):** the chain carries the custody
//!   attestation the enrolment certificate names ([`NodeChain::custody_attestation`]), checked
//!   before it is handed out, so that a verifier that decides on custody (the Receipt WAL's gate)
//!   can check it in turn.

use serde::{Deserialize, Serialize};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::limits::audit::NODE_AUDIT_KEY_MAX_LIFE;
use tatarus_core::{PodUid, SpiffeId, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{CustodyAttestation, PublicKey, SignError, SignatureAlgorithm, Signer};
use tatarus_trust::{
    CertificateError, CertifiedKey, NodeCertificateRequest, NodeChain, TrustRoots, WorkingKeyClass,
    issue_node_certificate, verify_custody_attestation, verify_node_chain,
};

/// Domain-separation prefix for dual proof-of-possession over a node audit key enrolment request.
pub const ENROLMENT_POP_DOMAIN: &[u8] = b"tatarusgate/node-audit-enrolment-pop/v1\0";

/// Maximum age (`as_of - requested_at`) permitted on a node audit key enrolment request
/// so an attacker cannot enrol a freshly generated key with a backdated `not_before`
/// covering historical rotation windows (`TG-AUD-063`).
pub const MAX_ENROLMENT_REQUEST_AGE: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Verified X.509-SVID peer identity extracted from the mTLS connection at the Enrolment endpoint (`OBS-070`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSvidAttestation {
    /// Workload SPIFFE ID authenticated on the mTLS peer certificate.
    pub spiffe_id: SpiffeId,
    /// Public key of the peer's current X.509-SVID.
    pub svid_public_key: PublicKey,
    /// Start of the SVID's validity window.
    pub svid_not_before: UnixMillis,
    /// End of the SVID's validity window.
    pub svid_not_after: UnixMillis,
    /// Pod instance UID attested by SPIRE, when present.
    pub pod_uid: Option<PodUid>,
}

impl VerifiedSvidAttestation {
    /// Returns `true` when `now` falls strictly inside `[svid_not_before, svid_not_after)`.
    #[must_use]
    pub fn is_valid_at(&self, now: UnixMillis) -> bool {
        self.svid_not_before <= now && now < self.svid_not_after
    }
}

/// Canonical payload signed by both the node's SVID key and its fresh Ed25519 audit key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CanonicalEnrolmentBinding {
    schema: &'static str,
    node_id: SpiffeId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pod_uid: Option<PodUid>,
    audit_public_key: PublicKey,
    svid_public_key: PublicKey,
    requested_at: UnixMillis,
    not_after: UnixMillis,
}

/// Request submitted by an enforcement point at start-up to enrol its Ed25519 audit key (`OBS-069`, `OBS-070`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditKeyEnrolmentRequest {
    /// Claimed workload SPIFFE ID of the node.
    pub node_id: SpiffeId,
    /// Claimed pod UID of the node, if bound.
    pub pod_uid: Option<PodUid>,
    /// Newly generated Ed25519 audit public key.
    pub audit_public_key: PublicKey,
    /// Timestamp of the enrolment request.
    pub requested_at: UnixMillis,
    /// Requested expiry of the node audit certificate (`<= requested_at + NODE_AUDIT_KEY_MAX_LIFE`).
    pub not_after: UnixMillis,
    /// Proof-of-possession signature made by the node's current SVID private key.
    pub svid_pop_signature: Vec<u8>,
    /// Proof-of-possession signature made by the fresh Ed25519 audit private key.
    pub audit_key_pop_signature: Vec<u8>,
}

/// Result of a verified and issued node audit key enrolment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledNodeAuditKey {
    /// Two-certificate chain (`enrolment_certificate` + `node_certificate`), carrying the
    /// custody attestation the enrolment certificate names.
    pub chain: NodeChain,
    /// Verified [`CertifiedKey`] snapshot at the moment of issuance.
    pub certified: CertifiedKey,
}

/// Why a node audit key enrolment was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnrolmentError {
    /// `OBS-070`: No SVID attestation was presented on the connection.
    #[error("node audit key enrolment requires a verified SVID attestation")]
    MissingSvidAttestation,
    /// `OBS-070`: The presented SVID is expired or not yet valid at `as_of`.
    #[error("the presented SVID is not valid at the enrolment timestamp")]
    SvidExpiredOrNotYetValid,
    /// `OBS-070`: The SVID belongs to a different workload than `request.node_id`.
    #[error("the presented SVID workload does not match the requested node identity")]
    WorkloadIdentityMismatch,
    /// `OBS-070`: The SVID pod UID does not match `request.pod_uid`.
    #[error("the presented SVID pod UID does not match the requested pod UID")]
    PodUidMismatch,
    /// `OBS-069`: Node audit keys must be Ed25519.
    #[error("node audit key must use Ed25519, got {0:?}")]
    AuditKeyNotEd25519(SignatureAlgorithm),
    /// `OBS-071`: The rotating X.509-SVID key itself must never be enrolled as the receipt audit key.
    #[error("the SVID key itself must not be enrolled as the node audit key")]
    SvidKeyReusedAsAuditKey,
    /// Requested validity window is empty or exceeds [`NODE_AUDIT_KEY_MAX_LIFE`].
    #[error("requested node audit key lifetime is invalid or exceeds 30 days")]
    InvalidAuditLifetime,
    /// Canonical serialization of the enrolment binding failed.
    #[error("failed to canonicalize enrolment binding: {0}")]
    CanonicalEncoding(String),
    /// Proof-of-possession signature by the SVID key failed verification.
    #[error("SVID proof-of-possession signature failed verification")]
    InvalidSvidProofOfPossession,
    /// Proof-of-possession signature by the Ed25519 audit key failed verification.
    #[error("audit key proof-of-possession signature failed verification")]
    InvalidAuditKeyProofOfPossession,
    /// Signing failed while building an enrolment request on the node.
    #[error("signing enrolment request failed: {0}")]
    SigningFailed(#[from] SignError),
    /// Underlying [`tatarus_trust`] certificate issuance/verification failed.
    #[error("certificate issuance failed: {0}")]
    Certificate(#[from] CertificateError),
}

fn build_pop_message(
    node_id: &SpiffeId,
    pod_uid: Option<&PodUid>,
    audit_public_key: &PublicKey,
    svid_public_key: &PublicKey,
    requested_at: UnixMillis,
    not_after: UnixMillis,
) -> Result<Vec<u8>, EnrolmentError> {
    let binding = CanonicalEnrolmentBinding {
        schema: "tatarusgate/node-audit-enrolment-pop/v1",
        node_id: node_id.clone(),
        pod_uid: pod_uid.cloned(),
        audit_public_key: audit_public_key.clone(),
        svid_public_key: svid_public_key.clone(),
        requested_at,
        not_after,
    };
    let canonical = canonical_bytes_of(&binding)
        .map_err(|e| EnrolmentError::CanonicalEncoding(e.to_string()))?;
    let mut msg = Vec::with_capacity(ENROLMENT_POP_DOMAIN.len().saturating_add(canonical.len()));
    msg.extend_from_slice(ENROLMENT_POP_DOMAIN);
    msg.extend_from_slice(&canonical);
    Ok(msg)
}

/// Constructs a dual-signed [`AuditKeyEnrolmentRequest`] on the enforcement point at start-up.
///
/// # Errors
/// Returns [`EnrolmentError`] if `audit_signer` is not Ed25519, equals `svid_signer`'s public key,
/// has an invalid window, or fails signing.
pub fn sign_enrolment_request(
    node_id: SpiffeId,
    pod_uid: Option<PodUid>,
    svid_signer: &dyn Signer,
    audit_signer: &dyn Signer,
    requested_at: UnixMillis,
    not_after: UnixMillis,
) -> Result<AuditKeyEnrolmentRequest, EnrolmentError> {
    let audit_pub = audit_signer.public_key();
    let svid_pub = svid_signer.public_key();
    if audit_pub.algorithm() != SignatureAlgorithm::Ed25519 {
        return Err(EnrolmentError::AuditKeyNotEd25519(audit_pub.algorithm()));
    }
    if audit_pub == svid_pub {
        return Err(EnrolmentError::SvidKeyReusedAsAuditKey);
    }
    if requested_at >= not_after || not_after.since(requested_at) > NODE_AUDIT_KEY_MAX_LIFE {
        return Err(EnrolmentError::InvalidAuditLifetime);
    }
    let pop_bytes = build_pop_message(
        &node_id,
        pod_uid.as_ref(),
        &audit_pub,
        &svid_pub,
        requested_at,
        not_after,
    )?;
    let svid_pop_signature = svid_signer.sign(&pop_bytes)?;
    let audit_key_pop_signature = audit_signer.sign(&pop_bytes)?;

    Ok(AuditKeyEnrolmentRequest {
        node_id,
        pod_uid,
        audit_public_key: audit_pub,
        requested_at,
        not_after,
        svid_pop_signature,
        audit_key_pop_signature,
    })
}

/// Verifies an [`AuditKeyEnrolmentRequest`] against the mTLS peer's [`VerifiedSvidAttestation`]
/// and issues a certified [`NodeChain`] (`OBS-069`, `OBS-070`, `OBS-071`).
///
/// `enrolment_custody` is the custody attestation `enrolment_cert` was issued on, the one it
/// names. The chain carries it ([`NodeChain::custody_attestation`]), and it is checked against
/// the issued chain under `roots` before the chain is handed out
/// ([`tatarus_trust::verify_custody_attestation`]).
///
/// Passing `svid: None` always fails closed with [`EnrolmentError::MissingSvidAttestation`].
///
/// # Errors
/// Returns [`EnrolmentError`] on missing/expired/mismatched SVID, non-Ed25519 audit key, SVID key
/// reuse, invalid proof-of-possession, or certificate issuance failure, and
/// [`EnrolmentError::Certificate`] when `enrolment_custody` is not the attestation
/// `enrolment_cert` names or does not check under `roots`.
pub fn enrol_node_audit_key(
    request: &AuditKeyEnrolmentRequest,
    svid: Option<&VerifiedSvidAttestation>,
    enrolment_signer: &dyn Signer,
    enrolment_cert: &Envelope,
    enrolment_custody: &CustodyAttestation,
    roots: &TrustRoots,
    as_of: UnixMillis,
) -> Result<EnrolledNodeAuditKey, EnrolmentError> {
    let att = svid.ok_or(EnrolmentError::MissingSvidAttestation)?;
    if !att.is_valid_at(as_of) {
        return Err(EnrolmentError::SvidExpiredOrNotYetValid);
    }
    if att.spiffe_id != request.node_id {
        return Err(EnrolmentError::WorkloadIdentityMismatch);
    }
    if att.pod_uid != request.pod_uid {
        return Err(EnrolmentError::PodUidMismatch);
    }
    if request.audit_public_key.algorithm() != SignatureAlgorithm::Ed25519 {
        return Err(EnrolmentError::AuditKeyNotEd25519(
            request.audit_public_key.algorithm(),
        ));
    }
    if request.audit_public_key == att.svid_public_key {
        return Err(EnrolmentError::SvidKeyReusedAsAuditKey);
    }
    if request.requested_at > as_of
        || as_of.since(request.requested_at) > MAX_ENROLMENT_REQUEST_AGE
        || request.requested_at >= request.not_after
        || as_of >= request.not_after
        || request.not_after.since(request.requested_at) > NODE_AUDIT_KEY_MAX_LIFE
    {
        return Err(EnrolmentError::InvalidAuditLifetime);
    }

    let pop_bytes = build_pop_message(
        &request.node_id,
        request.pod_uid.as_ref(),
        &request.audit_public_key,
        &att.svid_public_key,
        request.requested_at,
        request.not_after,
    )?;

    att.svid_public_key
        .verify(&pop_bytes, &request.svid_pop_signature)
        .map_err(|_| EnrolmentError::InvalidSvidProofOfPossession)?;
    request
        .audit_public_key
        .verify(&pop_bytes, &request.audit_key_pop_signature)
        .map_err(|_| EnrolmentError::InvalidAuditKeyProofOfPossession)?;

    // TG-AUD-063: clamp `not_before` to `as_of` so a newly enrolled audit key is
    // never certified valid prior to the authoritative enrolment timestamp.
    let chain = issue_node_certificate(
        enrolment_signer,
        enrolment_cert,
        NodeCertificateRequest {
            key: request.audit_public_key.clone(),
            subject: request.node_id.clone(),
            pod_uid: request.pod_uid.clone(),
            issued_at: as_of,
            not_before: as_of,
            not_after: request.not_after,
        },
    )?
    .with_custody_attestation(enrolment_custody.clone());

    let certified = verify_node_chain(&chain, roots, as_of)?;
    if certified.class() != WorkingKeyClass::NodeAudit {
        return Err(EnrolmentError::Certificate(CertificateError::WrongClass));
    }
    // A chain whose attestation is not the one its enrolment certificate names would be
    // attributed at evaluation custody by every verifier; say so now instead.
    verify_custody_attestation(&certified, enrolment_custody, roots)?;

    Ok(EnrolledNodeAuditKey { chain, certified })
}
