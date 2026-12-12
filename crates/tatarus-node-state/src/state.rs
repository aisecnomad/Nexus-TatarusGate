//! Per-node certified security state signing and verification (`RMP-039`, `RMP-046`).
//!
//! DORMANT (2026-12-07, M-144-1): no workspace crate currently depends on
//! `tatarus-node-state` yet. [`NodeKeyRevocationList`] provides canonical JSON
//! serialization and atomic `0o600` durable file persistence
//! ([`NodeKeyRevocationList::save_to_path`] / [`NodeKeyRevocationList::load_from_path`]),
//! and any future delegation-tree consumer MUST persist and reload the
//! revocation list before verifying node states. See `docs/kernel/known-limits.md`.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{KeyId, PodUid, Sha256Digest, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::random::random_array;
use tatarus_crypto::sig::{SignatureAlgorithm, Signer};
use tatarus_trust::{
    CertificateError, CertificateSerial, CertifiedKey, NodeChain, TrustRoots, verify_node_chain,
};

/// DSSE payload type for node-signed delegation-tree security state.
pub const NODE_STATE_PAYLOAD_TYPE: &str = "application/vnd.tatarusgate.node-state.v1+json";

const MAX_STATE_BYTES: usize = 16 * 1024;
const STATE_LIMITS: Limits = Limits::new(MAX_STATE_BYTES, 8, 256);

/// Maximum serialized size (`256 KiB`) accepted when loading a persisted
/// [`NodeKeyRevocationList`] (`M-144-1`).
pub const MAX_REVOCATION_LIST_BYTES: usize = 256 * 1024;
const REVOCATION_LIST_MAX_NODES: usize = 16_384;
const REVOCATION_LIST_LIMITS: Limits =
    Limits::new(MAX_REVOCATION_LIST_BYTES, 8, REVOCATION_LIST_MAX_NODES);

/// Maximum lifetime (`expires_at - signed_at`) permitted for a signed node security
/// state, matching the 8-hour maximum delegation tree lifetime (`TG-AUD-068`).
pub const MAX_NODE_STATE_TTL: std::time::Duration = std::time::Duration::from_secs(8 * 60 * 60);

/// Maximum active tree high-water marks retained by [`NodeStateVerifier`] before
/// evicting expired entries (`TG-AUD-068`).
pub const MAX_TRACKED_TREE_WATERMARKS: usize = 65_536;

/// Maximum active tree high-water marks any single node [`SpiffeId`] may hold in
/// [`NodeStateVerifier`] (`CCA-008`), preventing one compromised node from starving
/// other nodes of global watermark capacity.
pub const MAX_WATERMARKS_PER_NODE: usize = 16_384;

/// Maximum authoritative `Txn -> Subject` bindings retained by [`NodeStateVerifier`] (`CCA-008`).
pub const MAX_AUTHORITATIVE_TXN_BINDINGS: usize = 65_536;

/// Upper bound on plausible node `key_epoch` values accepted during non-authoritative
/// compromise re-signing (`CCA-055`), preventing `u64::MAX` epoch inflation attacks.
pub const MAX_KEY_EPOCH: u64 = 1_000_000;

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
    /// Reading or atomically persisting the durable [`NodeKeyRevocationList`] failed (`M-144-1`).
    #[error("node key revocation persistence failed: {0}")]
    Persistence(#[from] io::Error),
    /// A state's `key_epoch` is at or above [`MAX_KEY_EPOCH`], so
    /// [`NodeStateVerifier`] does not advance a watermark to it: a key that
    /// is later found compromised could otherwise pin the tree's watermark
    /// above every honest replacement (`CCA-055`).
    #[error("node state key_epoch is at or above MAX_KEY_EPOCH")]
    EpochOutOfRange,
    /// The revocation list with another entry would exceed what
    /// [`NodeKeyRevocationList::load_from_path`] reads back
    /// ([`MAX_REVOCATION_LIST_BYTES`]), so it is refused rather than saved
    /// unreadable (`M-144-1`).
    #[error("node key revocation list is full")]
    RevocationListFull,
    /// A single node exceeded its per-node watermark quota in [`NodeStateVerifier`] (`CCA-008`).
    #[error("node {node_id} exceeded its per-node watermark quota")]
    NodeQuotaExceeded {
        /// Node SPIFFE ID whose watermark quota was exhausted.
        node_id: SpiffeId,
    },
}

/// Per-node revocation list of compromised node audit keys (`RMP-046`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    ///
    /// The list never grows past what [`Self::load_from_path`] reads back: a
    /// list saved past [`MAX_REVOCATION_LIST_BYTES`] could never be loaded
    /// again, and a node could not start until someone edited the file by
    /// hand, which is the un-revoke persistence exists to prevent.
    ///
    /// # Errors
    /// [`NodeStateError::RevocationListFull`] when the list with this entry
    /// would not load again; the list is then left as it was.
    pub fn revoke(
        &mut self,
        key_id: KeyId,
        serial: CertificateSerial,
    ) -> Result<(), NodeStateError> {
        let new_key = self.revoked_keys.insert(key_id.clone());
        let new_serial = self.revoked_serials.insert(serial);
        if !new_key && !new_serial {
            return Ok(());
        }
        if self.surely_loads() || self.loads_again() {
            return Ok(());
        }
        if new_key {
            self.revoked_keys.remove(&key_id);
        }
        if new_serial {
            self.revoked_serials.remove(&serial);
        }
        Err(NodeStateError::RevocationListFull)
    }

    /// Whether the list surely serialises within what loads again, by an
    /// upper bound on its canonical size and node count that costs no
    /// serialisation. Every character is counted at the most canonical JSON
    /// spends on it, and every entry at two quotes and a comma.
    fn surely_loads(&self) -> bool {
        fn quoted_len(text: &str) -> usize {
            text.chars()
                .map(|c| match c {
                    '"' | '\\' => 2,
                    c if u32::from(c) < 0x20 || c == '\u{7f}' => 6,
                    c => c.len_utf8(),
                })
                .sum::<usize>()
                .saturating_add(3)
        }
        let bytes = self
            .revoked_keys
            .iter()
            .map(|key| quoted_len(key.as_str()))
            .chain(
                self.revoked_serials
                    .iter()
                    .map(|serial| quoted_len(&serial.to_hex())),
            )
            .fold(64_usize, usize::saturating_add);
        let nodes = self
            .revoked_keys
            .len()
            .saturating_add(self.revoked_serials.len())
            .saturating_mul(2)
            .saturating_add(16);
        bytes <= MAX_REVOCATION_LIST_BYTES && nodes <= REVOCATION_LIST_MAX_NODES
    }

    /// Whether the list, serialised, is read back by
    /// [`Self::from_canonical_bytes`].
    fn loads_again(&self) -> bool {
        self.to_canonical_bytes()
            .is_ok_and(|bytes| Self::from_canonical_bytes(&bytes).is_ok())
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

    /// Serializes this revocation list into RFC 8785 canonical JSON bytes.
    ///
    /// # Errors
    /// Returns [`NodeStateError::Canonical`] if canonical encoding fails.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, NodeStateError> {
        canonical_bytes_of(self).map_err(|_| NodeStateError::Canonical)
    }

    /// Parses and verifies a revocation list from strict RFC 8785 canonical JSON bytes.
    ///
    /// # Errors
    /// Returns [`NodeStateError::Canonical`] if `bytes` exceed [`MAX_REVOCATION_LIST_BYTES`],
    /// contain unknown or duplicate fields, or are not in canonical form.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, NodeStateError> {
        if bytes.len() > MAX_REVOCATION_LIST_BYTES {
            return Err(NodeStateError::Canonical);
        }
        let parsed: Self =
            parse_as(bytes, &REVOCATION_LIST_LIMITS).map_err(|_| NodeStateError::Canonical)?;
        let roundtrip = parsed.to_canonical_bytes()?;
        if roundtrip != bytes {
            return Err(NodeStateError::Canonical);
        }
        Ok(parsed)
    }

    /// Atomically persists this revocation list to `path` (`0o600` regular file,
    /// `fsync`ed temporary file + atomic rename + parent directory sync) so a
    /// process restart cannot un-revoke a compromised node key (`M-144-1`).
    ///
    /// The bytes written are first read back as [`Self::from_canonical_bytes`]
    /// reads them, so nothing is saved that [`Self::load_from_path`] refuses.
    ///
    /// # Errors
    /// Refuses an update that would drop a persisted key or serial. Reload the
    /// current list, add the revocation again and retry. Unix writers serialize
    /// on the private parent directory because the file is replaced on rename.
    /// Also refuses non-regular destinations, missing parent directories, CSPRNG failures,
    /// canonical encoding failures, bytes that would not load again
    /// ([`NodeStateError::RevocationListFull`]), or I/O errors, including a
    /// failed `fsync` of the parent directory after the rename.
    pub fn save_to_path(&self, path: &Path) -> Result<(), NodeStateError> {
        if path.as_os_str().is_empty() {
            return Err(NodeStateError::Persistence(io::Error::new(
                io::ErrorKind::InvalidInput,
                "revocation list path must not be empty",
            )));
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            return Err(NodeStateError::Persistence(io::Error::new(
                io::ErrorKind::InvalidInput,
                "revocation list path must name a regular UTF-8 file",
            )));
        };
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        // Hold this descriptor through the directory sync. Locking the file
        // itself would leave another writer with a lock on the old inode.
        #[cfg(unix)]
        let directory = fs::File::open(parent)?;
        #[cfg(unix)]
        directory.lock()?;
        match fs::symlink_metadata(path) {
            Ok(_) => {
                let persisted = Self::load_from_path(path)?;
                if !self.revoked_keys.is_superset(&persisted.revoked_keys)
                    || !self.revoked_serials.is_superset(&persisted.revoked_serials)
                {
                    return Err(NodeStateError::StateRollback);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        let bytes = self.to_canonical_bytes()?;
        if Self::from_canonical_bytes(&bytes).is_err() {
            return Err(NodeStateError::RevocationListFull);
        }
        let nonce = random_array::<8>().map_err(|_| {
            NodeStateError::Persistence(io::Error::other("CSPRNG unavailable for temp file nonce"))
        })?;
        let mut suffix = String::with_capacity(16);
        for b in nonce {
            suffix.push_str(&format!("{b:02x}"));
        }
        let tmp_path = parent.join(format!(".{file_name}.tmp.{suffix}"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut tmp_file = opts.open(&tmp_path)?;
        let write_and_sync = (|| -> io::Result<()> {
            tmp_file.write_all(&bytes)?;
            tmp_file.sync_all()?;
            drop(tmp_file);
            fs::rename(&tmp_path, path)?;
            // Until the directory is synced the rename may not survive a
            // crash, and the old list (without this revocation) would come
            // back: that is an error, not a success.
            #[cfg(unix)]
            directory.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_and_sync {
            drop(fs::remove_file(&tmp_path));
            return Err(NodeStateError::Persistence(err));
        }
        Ok(())
    }

    /// Loads and verifies a persisted revocation list from `path` (`M-144-1`).
    ///
    /// # Errors
    /// Refuses symlinks, non-regular files, TOCTOU descriptor swaps, oversized files,
    /// non-canonical JSON, or I/O failures.
    pub fn load_from_path(path: &Path) -> Result<Self, NodeStateError> {
        let sym = fs::symlink_metadata(path)?;
        if !sym.file_type().is_file() {
            return Err(NodeStateError::Persistence(io::Error::new(
                io::ErrorKind::InvalidInput,
                "revocation list path is not a regular file",
            )));
        }
        let file = fs::File::open(path)?;
        let fd_meta = file.metadata()?;
        if !fd_meta.file_type().is_file() {
            return Err(NodeStateError::Persistence(io::Error::new(
                io::ErrorKind::InvalidInput,
                "opened revocation list descriptor is not a regular file",
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if sym.dev() != fd_meta.dev() || sym.ino() != fd_meta.ino() {
                return Err(NodeStateError::Persistence(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "revocation list path changed during open",
                )));
            }
        }
        let cap = u64::try_from(MAX_REVOCATION_LIST_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut buf = Vec::new();
        file.take(cap).read_to_end(&mut buf)?;
        if buf.len() > MAX_REVOCATION_LIST_BYTES {
            return Err(NodeStateError::Canonical);
        }
        Self::from_canonical_bytes(&buf)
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
struct WatermarkScope {
    txn: Txn,
    node_id: SpiffeId,
    pod_uid: Option<PodUid>,
}

#[derive(Debug, Clone)]
struct TreeWatermark {
    /// The key that signed the state the watermark was taken from. Once it
    /// is revoked the watermark no longer binds: a compromised key could
    /// have raised it past every honest replacement (`CCA-055`).
    signer: (KeyId, CertificateSerial),
    sub: Subject,
    key_epoch: u64,
    revocation_seq: u64,
    signed_at: UnixMillis,
    expires_at: UnixMillis,
    tainted: bool,
}

/// What every node has said about one delegation tree: the subject first
/// accepted for it and whether any node has reported it tainted. Kept until
/// the last accepted state for the tree expires.
#[derive(Debug, Clone)]
struct TxnRecord {
    sub: Subject,
    /// The key whose state set `sub`; once it is revoked the subject no
    /// longer binds. Taint stays whoever set it: it only ever restricts.
    sub_signer: (KeyId, CertificateSerial),
    tainted: bool,
    expires_at: UnixMillis,
}

/// Stateful node-state verifier enforcing per-`(Txn, node_id, pod_uid)` monotonic
/// high-water marks on `(key_epoch, revocation_seq, signed_at)`, per-node watermark
/// quotas, `Txn -> Subject` consistency, irreversible taint, and cryptographic
/// `state_digest` verification (`TG-AUD-068`, `CCA-008`).
///
/// The watermarks are per node and pod, so one node's inflated epoch cannot
/// refuse another node's genuine state. The subject and the taint are per
/// tree, whichever node reports them: once any node reports a tree tainted,
/// no node's untainted state for it is accepted, and every node's state for
/// a tree must name the subject first accepted for it, or, while one is
/// registered, the authoritative subject from
/// [`NodeStateVerifier::bind_authoritative_txn`].
#[derive(Debug, Clone)]
pub struct NodeStateVerifier {
    trees: std::collections::BTreeMap<WatermarkScope, TreeWatermark>,
    txn_records: std::collections::BTreeMap<Txn, TxnRecord>,
    per_node_counts: std::collections::BTreeMap<SpiffeId, usize>,
    authoritative_txns: std::collections::BTreeMap<Txn, (Subject, UnixMillis)>,
    max_total_watermarks: usize,
    max_per_node_watermarks: usize,
}

impl Default for NodeStateVerifier {
    fn default() -> Self {
        Self::with_quotas(MAX_TRACKED_TREE_WATERMARKS, MAX_WATERMARKS_PER_NODE)
    }
}

impl NodeStateVerifier {
    /// Creates a fresh stateful verifier with [`MAX_TRACKED_TREE_WATERMARKS`] global
    /// capacity and [`MAX_WATERMARKS_PER_NODE`] per-node quota (`CCA-008`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a fresh stateful verifier with explicit global and per-node watermark caps.
    #[must_use]
    pub fn with_quotas(max_total_watermarks: usize, max_per_node_watermarks: usize) -> Self {
        let total = max_total_watermarks.max(1);
        let per_node = max_per_node_watermarks.clamp(1, total);
        Self {
            trees: std::collections::BTreeMap::new(),
            txn_records: std::collections::BTreeMap::new(),
            per_node_counts: std::collections::BTreeMap::new(),
            authoritative_txns: std::collections::BTreeMap::new(),
            max_total_watermarks: total,
            max_per_node_watermarks: per_node,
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

    /// Registers an authoritative `Txn -> Subject` record from the Token Service so
    /// any node signing a state for `txn` with a different `sub` is rejected with
    /// [`NodeStateError::IdentityMismatch`] (`CCA-008`).
    ///
    /// # Errors
    /// Fails closed with [`NodeStateError::TimeWindow`] if `expires_at <= now`,
    /// [`NodeStateError::IdentityMismatch`] if `txn` is already bound to a different
    /// active `Subject`, or [`NodeStateError::StateRollback`] if capacity is exhausted.
    pub fn bind_authoritative_txn(
        &mut self,
        txn: Txn,
        sub: Subject,
        expires_at: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), NodeStateError> {
        if expires_at <= now {
            return Err(NodeStateError::TimeWindow);
        }
        if let Some((existing_sub, existing_exp)) = self.authoritative_txns.get(&txn)
            && *existing_exp > now
            && existing_sub != &sub
        {
            return Err(NodeStateError::IdentityMismatch);
        }
        if !self.authoritative_txns.contains_key(&txn)
            && self.authoritative_txns.len() >= MAX_AUTHORITATIVE_TXN_BINDINGS
        {
            self.authoritative_txns.retain(|_, (_, exp)| *exp > now);
            if self.authoritative_txns.len() >= MAX_AUTHORITATIVE_TXN_BINDINGS {
                return Err(NodeStateError::StateRollback);
            }
        }
        self.authoritative_txns.insert(txn, (sub, expires_at));
        Ok(())
    }

    fn prune_expired(&mut self, now: UnixMillis) {
        self.trees.retain(|_, wm| wm.expires_at > now);
        self.txn_records.retain(|_, record| record.expires_at > now);
        self.per_node_counts.clear();
        for scope in self.trees.keys() {
            let count = self
                .per_node_counts
                .entry(scope.node_id.clone())
                .or_insert(0);
            *count = count.saturating_add(1);
        }
    }

    /// Verifies `signed` cryptographically via [`verify_node_state`], recomputes
    /// and compares `state_digest` (against `expected_payload` when provided, or
    /// [`TreeSecurityState::compute_binding_digest`] otherwise), checks `sub`
    /// against any registered authoritative `Txn` binding, and enforces monotonic
    /// per-`(Txn, node_id, pod_uid)` `(key_epoch, revocation_seq, signed_at)`,
    /// sticky taint, and per-node watermark quotas (`TG-AUD-068`, `CCA-008`).
    ///
    /// # Errors
    /// Fails closed on any [`verify_node_state`] failure, digest mismatch,
    /// a `key_epoch` at or above [`MAX_KEY_EPOCH`], a subject other than the
    /// tree's (authoritative, or first accepted), epoch/sequence/time
    /// rollback, taint cleared by any node, per-node quota exhaustion, or
    /// global watermark exhaustion.
    pub fn verify_and_advance(
        &mut self,
        signed: &SignedNodeState,
        expected_node: Option<&SpiffeId>,
        expected_payload: Option<&[u8]>,
        roots: &TrustRoots,
        revocations: &NodeKeyRevocationList,
        now: UnixMillis,
    ) -> Result<VerifiedNodeState, NodeStateError> {
        let verified = verify_node_state(signed, expected_node, roots, revocations, now)?;
        let expected_digest = match expected_payload {
            Some(bytes) => tatarus_crypto::sha256(bytes),
            None => verified.state.compute_binding_digest()?,
        };
        if verified.state.state_digest != expected_digest {
            return Err(NodeStateError::DigestMismatch);
        }
        if verified.state.key_epoch >= MAX_KEY_EPOCH {
            return Err(NodeStateError::EpochOutOfRange);
        }

        let authoritative_sub = self
            .authoritative_txns
            .get(&verified.state.txn)
            .filter(|(_, auth_exp)| *auth_exp > now)
            .map(|(sub, _)| sub.clone());
        if let Some(expected_sub) = &authoritative_sub
            && &verified.state.sub != expected_sub
        {
            return Err(NodeStateError::IdentityMismatch);
        }
        let record = self
            .txn_records
            .get(&verified.state.txn)
            .filter(|record| record.expires_at > now);
        let signer = (verified.key_id.clone(), verified.serial);
        let revoked =
            |(key_id, serial): &(KeyId, CertificateSerial)| revocations.is_revoked(key_id, serial);
        let standing_sub = record.filter(|record| !revoked(&record.sub_signer));
        if let Some(record) = record {
            // Without an authoritative subject, the first one accepted for
            // the tree stands, as it did when watermarks were per tree,
            // unless the key that set it has since been revoked.
            if authoritative_sub.is_none()
                && standing_sub.is_some()
                && verified.state.sub != record.sub
            {
                return Err(NodeStateError::IdentityMismatch);
            }
            if record.tainted && !verified.state.tainted {
                return Err(NodeStateError::StateRollback);
            }
        }
        let next_record = TxnRecord {
            sub: authoritative_sub.unwrap_or_else(|| verified.state.sub.clone()),
            sub_signer: standing_sub.map_or_else(|| signer.clone(), |r| r.sub_signer.clone()),
            tainted: verified.state.tainted || record.is_some_and(|r| r.tainted),
            expires_at: record.map_or(verified.state.expires_at, |r| {
                r.expires_at.max(verified.state.expires_at)
            }),
        };

        let scope = WatermarkScope {
            txn: verified.state.txn.clone(),
            node_id: verified.state.node_id.clone(),
            pod_uid: verified.state.pod_uid.clone(),
        };

        if let Some(prev) = self.trees.get(&scope) {
            let binds = !revoked(&prev.signer);
            if (binds
                && (verified.state.sub != prev.sub
                    || verified.state.key_epoch < prev.key_epoch
                    || verified.state.revocation_seq < prev.revocation_seq
                    || verified.state.signed_at < prev.signed_at))
                || (prev.tainted && !verified.state.tainted)
            {
                return Err(NodeStateError::StateRollback);
            }
        } else {
            let node_count = self
                .per_node_counts
                .get(&verified.state.node_id)
                .copied()
                .unwrap_or(0);
            if node_count >= self.max_per_node_watermarks
                || self.trees.len() >= self.max_total_watermarks
            {
                self.prune_expired(now);
            }
            let refreshed_node_count = self
                .per_node_counts
                .get(&verified.state.node_id)
                .copied()
                .unwrap_or(0);
            if refreshed_node_count >= self.max_per_node_watermarks {
                return Err(NodeStateError::NodeQuotaExceeded {
                    node_id: verified.state.node_id.clone(),
                });
            }
            if self.trees.len() >= self.max_total_watermarks {
                return Err(NodeStateError::StateRollback);
            }
            let entry = self
                .per_node_counts
                .entry(verified.state.node_id.clone())
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }

        self.txn_records
            .insert(verified.state.txn.clone(), next_record);
        self.trees.insert(
            scope,
            TreeWatermark {
                signer,
                sub: verified.state.sub.clone(),
                key_epoch: verified.state.key_epoch,
                revocation_seq: verified.state.revocation_seq,
                signed_at: verified.state.signed_at,
                expires_at: verified.state.expires_at,
                tainted: verified.state.tainted,
            },
        );
        Ok(verified)
    }
}
