//! Per-node certified security state signing and verification (`RMP-039`, `RMP-046`).

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{KeyId, PodUid, Sha256Digest, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::sig::{SignatureAlgorithm, Signer};
use tatarus_trust::{
    CertificateError, CertificateSerial, CertifiedKey, NodeChain, TrustRoots, verify_node_chain,
};

/// DSSE payload type for node-signed delegation-tree security state.
pub const NODE_STATE_PAYLOAD_TYPE: &str = "application/vnd.tatarusgate.node-state.v1+json";

const MAX_STATE_BYTES: usize = 16 * 1024;
const STATE_LIMITS: Limits = Limits::new(MAX_STATE_BYTES, 8, 256);

/// Security state for one active delegation tree produced and signed by a node (`RMP-039`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeSecurityState {
    /// Delegation tree identifier.
    pub txn: Txn,
    /// Originating human or workload principal.
    pub sub: Subject,
    /// Enforcement node SPIFFE ID that produced and signed this state.
    pub node_id: SpiffeId,
    /// Optional SPIRE-attested pod instance binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<PodUid>,
    /// Monotonic node key epoch incremented on key rotation or compromise re-sign.
    pub key_epoch: u64,
    /// Revocation journal sequence number the node verified when signing.
    pub revocation_seq: u64,
    /// Authenticated timestamp when this state was signed.
    pub signed_at: UnixMillis,
    /// Expiry timestamp after which this signed state is refused.
    pub expires_at: UnixMillis,
    /// Whether the tree carries untrusted-content taint.
    pub tainted: bool,
    /// SHA-256 digest of the canonical tree security-state payload.
    pub state_digest: Sha256Digest,
}

/// Wire representation of node-signed security state carrying its DSSE envelope and node chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedNodeState {
    /// Single-signature DSSE envelope over canonical JSON of [`TreeSecurityState`].
    pub envelope: Envelope,
    /// Enrolment certificate chain certifying the signing node's Ed25519 key.
    pub chain: NodeChain,
}

/// Verified security state returned only after chain, revocation, signature, and
/// attribution checks succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNodeState {
    /// Verified payload.
    pub state: TreeSecurityState,
    /// Certified key ID that signed this state.
    pub key_id: KeyId,
    /// Certificate serial of the node's certified key.
    pub serial: CertificateSerial,
}

/// Errors returned while signing or verifying node security state.
#[derive(Debug, thiserror::Error)]
pub enum NodeStateError {
    /// Node certificate chain failed verification under pinned trust roots.
    #[error("node certificate chain refused: {0}")]
    Chain(#[from] CertificateError),
    /// Node signing key is not Ed25519 or does not match the certified public key.
    #[error("node signing key does not match its Ed25519 node certificate")]
    KeyMismatch,
    /// Signing key is outside its certified validity window at the current time.
    #[error("node signing key is not in force at the current time")]
    KeyNotInForce,
    /// The signing node key or certificate serial has been revoked (`RMP-046`).
    #[error("node signing key {key_id} has been revoked")]
    KeyRevoked {
        /// Revoked key identifier.
        key_id: KeyId,
    },
    /// State claims a node ID or pod UID other than the signing key's certified subject.
    #[error("state node or pod identity does not match the certified signer")]
    IdentityMismatch,
    /// State failed strict canonical JSON encoding or decoding.
    #[error("canonical state encoding or decoding failed")]
    Canonical,
    /// DSSE signature count, payload type, key ID, or cryptographic signature failed.
    #[error("node state DSSE signature verification failed")]
    Signature,
    /// State timestamps are malformed, expired, or from the future.
    #[error("node state is outside its validity window")]
    TimeWindow,
    /// Compromise re-signing drill inputs are empty, inconsistent, or reuse the revoked key.
    #[error("compromise re-sign drill preconditions violated: {0}")]
    DrillPrecondition(&'static str),
}

/// Per-node revocation list of compromised node audit keys (`RMP-046`).
#[derive(Debug, Default, Clone)]
pub struct NodeKeyRevocationList {
    revoked_keys: BTreeSet<KeyId>,
    revoked_serials: BTreeSet<CertificateSerial>,
}

impl NodeKeyRevocationList {
    /// Creates an empty revocation list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Revokes a compromised node key by both its [`KeyId`] and [`CertificateSerial`].
    pub fn revoke(&mut self, key_id: KeyId, serial: CertificateSerial) {
        self.revoked_keys.insert(key_id);
        self.revoked_serials.insert(serial);
    }

    /// Returns `true` if either `key_id` or `serial` has been revoked.
    #[must_use]
    pub fn is_revoked(&self, key_id: &KeyId, serial: &CertificateSerial) -> bool {
        self.revoked_keys.contains(key_id) || self.revoked_serials.contains(serial)
    }

    /// Number of revoked node key IDs recorded.
    #[must_use]
    pub fn revoked_count(&self) -> usize {
        self.revoked_keys.len()
    }
}

/// Per-node certified signer holding one node's unique Ed25519 key (`RMP-039`).
pub struct NodeStateSigner {
    signer: Arc<dyn Signer>,
    certified: CertifiedKey,
    chain: NodeChain,
}

impl NodeStateSigner {
    /// Verifies `chain` against pinned `roots` at `now` and binds it to `signer`.
    ///
    /// # Errors
    /// Refuses untrusted chains, non-Ed25519 keys, or keys that do not match the chain.
    pub fn new(
        signer: Arc<dyn Signer>,
        chain: NodeChain,
        roots: &TrustRoots,
        now: UnixMillis,
    ) -> Result<Self, NodeStateError> {
        let certified = verify_node_chain(&chain, roots, now)?;
        if certified.public_key().algorithm() != SignatureAlgorithm::Ed25519 {
            return Err(NodeStateError::KeyMismatch);
        }
        if *certified.public_key() != signer.public_key() {
            return Err(NodeStateError::KeyMismatch);
        }
        Ok(Self {
            signer,
            certified,
            chain,
        })
    }

    /// The node SPIFFE ID certified by this signer's chain.
    #[must_use]
    pub fn subject(&self) -> &SpiffeId {
        self.certified.subject()
    }

    /// Optional SPIRE-attested pod UID bound in the node certificate.
    #[must_use]
    pub fn pod_uid(&self) -> Option<&PodUid> {
        self.certified.pod_uid()
    }

    /// Certified key ID of this node.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.certified.key_id()
    }

    /// Certificate serial of this node's certified key.
    #[must_use]
    pub fn serial(&self) -> &CertificateSerial {
        self.certified.serial()
    }

    /// Underlying enrolment certificate chain carried on signed states.
    #[must_use]
    pub const fn chain(&self) -> &NodeChain {
        &self.chain
    }

    /// Signs `state` under this node's certified Ed25519 key at `now`.
    ///
    /// # Errors
    /// Fails closed if the key is not in force, `state` names another node or pod,
    /// or timestamps are invalid.
    pub fn sign_tree_state(
        &self,
        state: &TreeSecurityState,
        now: UnixMillis,
    ) -> Result<SignedNodeState, NodeStateError> {
        if !self.certified.is_valid_at(now) {
            return Err(NodeStateError::KeyNotInForce);
        }
        if &state.node_id != self.certified.subject()
            || state.pod_uid.as_ref() != self.certified.pod_uid()
        {
            return Err(NodeStateError::IdentityMismatch);
        }
        if state.expires_at <= state.signed_at || state.signed_at > now {
            return Err(NodeStateError::TimeWindow);
        }
        let payload = canonical_bytes_of(state).map_err(|_| NodeStateError::Canonical)?;
        let envelope = dsse::sign(NODE_STATE_PAYLOAD_TYPE, &payload, &[self.signer.as_ref()])
            .map_err(|_| NodeStateError::Signature)?;
        Ok(SignedNodeState {
            envelope,
            chain: self.chain.clone(),
        })
    }
}

/// Verifies `signed` against pinned `roots` and `revocations` at `now` (`RMP-039`, `RMP-046`).
///
/// If `expected_node` is `Some`, refuses state signed by any other node's key.
///
/// # Errors
/// Fails closed on untrusted chain, revoked key, invalid signature, non-canonical JSON,
/// node/pod mismatch, or expired/future timestamps.
pub fn verify_node_state(
    signed: &SignedNodeState,
    expected_node: Option<&SpiffeId>,
    roots: &TrustRoots,
    revocations: &NodeKeyRevocationList,
    now: UnixMillis,
) -> Result<VerifiedNodeState, NodeStateError> {
    let certified = verify_node_chain(&signed.chain, roots, now)?;
    if certified.public_key().algorithm() != SignatureAlgorithm::Ed25519 {
        return Err(NodeStateError::KeyMismatch);
    }
    let enrolment_certified = tatarus_trust::verify_key_certificate(
        &signed.chain.enrolment_certificate,
        roots,
        tatarus_trust::WorkingKeyClass::EnrolmentSigning,
        certified.issued_at(),
    )?;
    if revocations.is_revoked(&enrolment_certified.key_id(), enrolment_certified.serial()) {
        return Err(NodeStateError::KeyRevoked {
            key_id: enrolment_certified.key_id(),
        });
    }
    let key_id = certified.key_id();
    let serial = *certified.serial();
    if revocations.is_revoked(&key_id, &serial) {
        return Err(NodeStateError::KeyRevoked { key_id });
    }
    if signed.envelope.payload_type != NODE_STATE_PAYLOAD_TYPE {
        return Err(NodeStateError::Signature);
    }
    if signed.envelope.signatures.len() != 1 {
        return Err(NodeStateError::Signature);
    }
    let sig = signed
        .envelope
        .signatures
        .first()
        .ok_or(NodeStateError::Signature)?;
    if sig.keyid != key_id {
        return Err(NodeStateError::Signature);
    }
    let expected_pk = certified.public_key().clone();
    dsse::verify(
        &signed.envelope,
        &|kid| (kid == &key_id).then(|| expected_pk.clone()),
        MAX_STATE_BYTES,
    )
    .map_err(|_| NodeStateError::Signature)?;

    let state: TreeSecurityState =
        parse_as(&signed.envelope.payload, &STATE_LIMITS).map_err(|_| NodeStateError::Canonical)?;
    let roundtrip = canonical_bytes_of(&state).map_err(|_| NodeStateError::Canonical)?;
    if roundtrip != signed.envelope.payload {
        return Err(NodeStateError::Canonical);
    }

    if &state.node_id != certified.subject() || state.pod_uid.as_ref() != certified.pod_uid() {
        return Err(NodeStateError::IdentityMismatch);
    }
    if let Some(expected) = expected_node
        && &state.node_id != expected
    {
        return Err(NodeStateError::IdentityMismatch);
    }
    if state.expires_at <= state.signed_at || state.signed_at > now || now >= state.expires_at {
        return Err(NodeStateError::TimeWindow);
    }
    if !certified.is_valid_at(state.signed_at) {
        return Err(NodeStateError::KeyNotInForce);
    }

    Ok(VerifiedNodeState {
        state,
        key_id,
        serial,
    })
}
