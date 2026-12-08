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

/// Maximum lifetime (`expires_at - signed_at`) permitted for a signed node security
/// state, matching the 8-hour maximum delegation tree lifetime (`TG-AUD-068`).
pub const MAX_NODE_STATE_TTL: std::time::Duration = std::time::Duration::from_secs(8 * 60 * 60);

/// Maximum active tree high-water marks retained by [`NodeStateVerifier`] across
/// all nodes before evicting expired entries (`TG-AUD-068`, `CCA-008`).
pub const MAX_TRACKED_TREE_WATERMARKS: usize = 65_536;

/// Default maximum active tree high-water marks retained per individual node identity
/// so one compromised or noisy node cannot exhaust global capacity (`CCA-008`).
pub const MAX_WATERMARKS_PER_NODE: usize = 4_096;

#[derive(Serialize)]
struct CanonicalStateDigestInput<'a> {
    schema: &'static str,
    txn: &'a Txn,
    sub: &'a Subject,
    node_id: &'a SpiffeId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pod_uid: Option<&'a PodUid>,
    key_epoch: u64,
    revocation_seq: u64,
    signed_at: UnixMillis,
    expires_at: UnixMillis,
    tainted: bool,
}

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

impl TreeSecurityState {
    /// Computes the canonical SHA-256 binding digest over all security-relevant
    /// fields of this [`TreeSecurityState`] (`TG-AUD-068`).
    ///
    /// # Errors
    /// Returns [`NodeStateError::Canonical`] if canonical JSON serialization fails.
    pub fn compute_binding_digest(&self) -> Result<Sha256Digest, NodeStateError> {
        let input = CanonicalStateDigestInput {
            schema: "tatarusgate/node-tree-security-state/v1",
            txn: &self.txn,
            sub: &self.sub,
            node_id: &self.node_id,
            pod_uid: self.pod_uid.as_ref(),
            key_epoch: self.key_epoch,
            revocation_seq: self.revocation_seq,
            signed_at: self.signed_at,
            expires_at: self.expires_at,
            tainted: self.tainted,
        };
        let bytes = canonical_bytes_of(&input).map_err(|_| NodeStateError::Canonical)?;
        Ok(tatarus_crypto::sha256(&bytes))
    }

    /// Populates `self.state_digest` with [`Self::compute_binding_digest`].
    ///
    /// # Errors
    /// Returns [`NodeStateError::Canonical`] if canonical JSON serialization fails.
    pub fn with_computed_digest(mut self) -> Result<Self, NodeStateError> {
        self.state_digest = self.compute_binding_digest()?;
        Ok(self)
    }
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
    /// State timestamps are malformed, expired, exceed [`MAX_NODE_STATE_TTL`], or are from the future.
    #[error("node state is outside its validity window")]
    TimeWindow,
    /// `state_digest` did not match the recomputed canonical or expected payload digest (`TG-AUD-068`).
    #[error("node state digest does not match recomputed canonical payload digest")]
    DigestMismatch,
    /// Replayed state attempted to roll back `key_epoch`, `revocation_seq`, `signed_at`, or clear `tainted` (`TG-AUD-068`).
    #[error("node state replay or taint/epoch rollback refused")]
    StateRollback,
    /// State was signed inside the suspected compromise window (`TG-AUD-003`).
    #[error("node state was signed during the suspected compromise window")]
    CompromiseWindow,
    /// Compromise re-signing drill inputs are empty, inconsistent, or reuse the revoked key.
    #[error("compromise re-sign drill preconditions violated: {0}")]
    DrillPrecondition(&'static str),
    /// Per-node or global watermark table capacity was exhausted (`CCA-008`).
    #[error("node state watermark capacity exceeded")]
    CapacityExceeded,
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
    /// or timestamps are invalid or exceed [`MAX_NODE_STATE_TTL`].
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
        if state.expires_at <= state.signed_at
            || state.signed_at > now
            || state.expires_at.since(state.signed_at) > MAX_NODE_STATE_TTL
        {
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
/// Enforces [`MAX_NODE_STATE_TTL`] on `expires_at - signed_at`. For stateful
/// per-tree replay, watermark, and `state_digest` enforcement (`TG-AUD-068`),
/// use [`NodeStateVerifier`].
///
/// # Errors
/// Fails closed on untrusted chain, revoked key, invalid signature, non-canonical JSON,
/// node/pod mismatch, or expired/future/over-TTL timestamps.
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
    let (Some(enrol_kid), Some(enrol_serial)) =
        (certified.enrolment_key_id(), certified.enrolment_serial())
    else {
        return Err(NodeStateError::Signature);
    };
    if revocations.is_revoked(enrol_kid, enrol_serial) {
        return Err(NodeStateError::KeyRevoked {
            key_id: enrol_kid.clone(),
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
    if state.expires_at <= state.signed_at
        || state.signed_at > now
        || now >= state.expires_at
        || state.expires_at.since(state.signed_at) > MAX_NODE_STATE_TTL
    {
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct WatermarkKey {
    txn: Txn,
    node_id: SpiffeId,
    pod_uid: Option<PodUid>,
}

#[derive(Debug, Clone)]
struct TreeWatermark {
    sub: Subject,
    key_epoch: u64,
    revocation_seq: u64,
    signed_at: UnixMillis,
    expires_at: UnixMillis,
    tainted: bool,
}

/// Stateful node-state verifier enforcing per-`(Txn, node_id, pod_uid)` monotonic
/// high-water marks on `(key_epoch, revocation_seq, signed_at)`, irreversible taint
/// (`tainted: true` can never regress to `false`), per-node capacity isolation, and
/// cryptographic `state_digest` verification (`TG-AUD-068`, `CCA-008`).
#[derive(Debug, Clone)]
pub struct NodeStateVerifier {
    trees: std::collections::BTreeMap<WatermarkKey, TreeWatermark>,
    per_node_counts: std::collections::BTreeMap<SpiffeId, usize>,
    max_global_watermarks: usize,
    max_watermarks_per_node: usize,
}

impl Default for NodeStateVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeStateVerifier {
    /// Creates a fresh stateful verifier with default global ([`MAX_TRACKED_TREE_WATERMARKS`])
    /// and per-node ([`MAX_WATERMARKS_PER_NODE`]) watermark quotas.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(MAX_TRACKED_TREE_WATERMARKS, MAX_WATERMARKS_PER_NODE)
    }

    /// Creates a stateful verifier with explicit global and per-node watermark limits
    /// (`CCA-008`).
    ///
    /// Both limits are clamped to at least `1`, and `max_per_node` is clamped to
    /// `<= max_global`.
    #[must_use]
    pub fn with_limits(max_global: usize, max_per_node: usize) -> Self {
        let global = max_global.max(1);
        let per_node = max_per_node.max(1).min(global);
        Self {
            trees: std::collections::BTreeMap::new(),
            per_node_counts: std::collections::BTreeMap::new(),
            max_global_watermarks: global,
            max_watermarks_per_node: per_node,
        }
    }

    /// Number of active `(Txn, node_id, pod_uid)` watermarks currently tracked.
    #[must_use]
    pub fn tracked_trees(&self) -> usize {
        self.trees.len()
    }

    /// Number of active watermarks currently tracked for `node_id`.
    #[must_use]
    pub fn tracked_trees_for_node(&self, node_id: &SpiffeId) -> usize {
        self.per_node_counts.get(node_id).copied().unwrap_or(0)
    }

    fn evict_expired_for_node(&mut self, node_id: &SpiffeId, now: UnixMillis) {
        let mut removed: usize = 0;
        self.trees.retain(|k, wm| {
            if &k.node_id == node_id && wm.expires_at <= now {
                removed = removed.saturating_add(1);
                false
            } else {
                true
            }
        });
        if removed > 0
            && let Some(count) = self.per_node_counts.get_mut(node_id)
        {
            *count = count.saturating_sub(removed);
            if *count == 0 {
                self.per_node_counts.remove(node_id);
            }
        }
    }

    fn evict_all_expired(&mut self, now: UnixMillis) {
        let mut removed_by_node: std::collections::BTreeMap<SpiffeId, usize> =
            std::collections::BTreeMap::new();
        self.trees.retain(|k, wm| {
            if wm.expires_at <= now {
                let entry = removed_by_node.entry(k.node_id.clone()).or_insert(0);
                *entry = entry.saturating_add(1);
                false
            } else {
                true
            }
        });
        for (node_id, removed) in removed_by_node {
            if let Some(count) = self.per_node_counts.get_mut(&node_id) {
                *count = count.saturating_sub(removed);
                if *count == 0 {
                    self.per_node_counts.remove(&node_id);
                }
            }
        }
    }

    /// Verifies `signed` cryptographically via [`verify_node_state`], recomputes
    /// and compares `state_digest` (against `expected_payload` when provided, or
    /// [`TreeSecurityState::compute_binding_digest`] otherwise), and enforces
    /// per-`(Txn, node_id, pod_uid)` monotonic `(key_epoch, revocation_seq, signed_at)`,
    /// sticky taint, and per-node capacity quotas (`TG-AUD-068`, `CCA-008`).
    ///
    /// When verifying against an authoritative Token Service `Txn -> Subject` record,
    /// prefer [`Self::verify_and_advance_with_subject`].
    ///
    /// # Errors
    /// Fails closed on any [`verify_node_state`] failure, digest mismatch,
    /// subject mismatch within the node's watermark, epoch/sequence/time
    /// rollback, taint clearing, or per-node/global watermark capacity exhaustion.
    pub fn verify_and_advance(
        &mut self,
        signed: &SignedNodeState,
        expected_node: Option<&SpiffeId>,
        expected_payload: Option<&[u8]>,
        roots: &TrustRoots,
        revocations: &NodeKeyRevocationList,
        now: UnixMillis,
    ) -> Result<VerifiedNodeState, NodeStateError> {
        self.verify_and_advance_with_subject(
            signed,
            expected_node,
            None,
            expected_payload,
            roots,
            revocations,
            now,
        )
    }

    /// Variant of [`Self::verify_and_advance`] that also enforces `verified.state.sub`
    /// against an authoritative Token Service `expected_sub` (`CCA-008`), preventing
    /// a compromised node from claiming another principal for an active `Txn`.
    ///
    /// # Errors
    /// As [`Self::verify_and_advance`], plus [`NodeStateError::IdentityMismatch`] if
    /// `expected_sub` is `Some` and differs from `verified.state.sub`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_advance_with_subject(
        &mut self,
        signed: &SignedNodeState,
        expected_node: Option<&SpiffeId>,
        expected_sub: Option<&Subject>,
        expected_payload: Option<&[u8]>,
        roots: &TrustRoots,
        revocations: &NodeKeyRevocationList,
        now: UnixMillis,
    ) -> Result<VerifiedNodeState, NodeStateError> {
        let verified = verify_node_state(signed, expected_node, roots, revocations, now)?;
        if let Some(auth_sub) = expected_sub
            && &verified.state.sub != auth_sub
        {
            return Err(NodeStateError::IdentityMismatch);
        }
        let expected_digest = match expected_payload {
            Some(bytes) => tatarus_crypto::sha256(bytes),
            None => verified.state.compute_binding_digest()?,
        };
        if verified.state.state_digest != expected_digest {
            return Err(NodeStateError::DigestMismatch);
        }

        let key = WatermarkKey {
            txn: verified.state.txn.clone(),
            node_id: verified.state.node_id.clone(),
            pod_uid: verified.state.pod_uid.clone(),
        };

        let merged_expires_at = if let Some(prev) = self.trees.get(&key) {
            if verified.state.sub != prev.sub
                || verified.state.key_epoch < prev.key_epoch
                || verified.state.revocation_seq < prev.revocation_seq
                || verified.state.signed_at < prev.signed_at
                || (prev.tainted && !verified.state.tainted)
            {
                return Err(NodeStateError::StateRollback);
            }
            // Never shrink an existing watermark's expiry so a node cannot prematurely
            // evict its own high-water mark to clear taint or reset key_epoch.
            prev.expires_at.max(verified.state.expires_at)
        } else {
            let node_count = self.tracked_trees_for_node(&verified.state.node_id);
            if node_count >= self.max_watermarks_per_node {
                self.evict_expired_for_node(&verified.state.node_id, now);
                if self.tracked_trees_for_node(&verified.state.node_id)
                    >= self.max_watermarks_per_node
                {
                    return Err(NodeStateError::CapacityExceeded);
                }
            }
            if self.trees.len() >= self.max_global_watermarks {
                self.evict_all_expired(now);
                if self.trees.len() >= self.max_global_watermarks {
                    return Err(NodeStateError::CapacityExceeded);
                }
            }
            let entry = self
                .per_node_counts
                .entry(verified.state.node_id.clone())
                .or_insert(0);
            *entry = entry.saturating_add(1);
            verified.state.expires_at
        };

        self.trees.insert(
            key,
            TreeWatermark {
                sub: verified.state.sub.clone(),
                key_epoch: verified.state.key_epoch,
                revocation_seq: verified.state.revocation_seq,
                signed_at: verified.state.signed_at,
                expires_at: merged_expires_at,
                tainted: verified.state.tainted,
            },
        );
        Ok(verified)
    }
}
