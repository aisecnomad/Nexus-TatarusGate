//! Records: a signed statement in its envelope, and what it takes to trust one.
//!
//! A [`WalRecord`] is an envelope that has been read and sized but not
//! trusted. [`WalRecord::verify`] turns it into a [`VerifiedRecord`], which
//! can be made only by a record whose signature checks out under a certified
//! node audit key that names the same workload as the statement.
//! [`NodeSigner`] is the writer's side: it signs only what a replica would
//! accept, and says why not before anything is sent.

use std::sync::Arc;

use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Clock, KeyCustody, KeyId, PodUid, Reason, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::dsse::{self, DsseError, Envelope};
use tatarus_crypto::{PublicKey, SignatureAlgorithm, Signer, sha256};
use tatarus_trust::{
    CertificateError, CertifiedKey, KeyCertificate, NodeChain, TrustRoots, WorkingKeyClass,
    verify_node_chain,
};

use crate::statement::{MAX_PAYLOAD_BYTES, Statement, StatementError, StatementKind};

/// The largest envelope a record may have, in bytes of canonical JSON. The
/// largest payload is base64-encoded inside it.
pub const MAX_ENVELOPE_BYTES: usize = 32 * 1024;

/// The limits applied while an envelope is parsed.
const ENVELOPE_LIMITS: Limits = Limits::new(MAX_ENVELOPE_BYTES, 8, 128);

/// Why a record was not accepted. No variant carries text from the record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    /// The envelope's payload type is not one the WAL stores.
    #[error("the payload type is not one the WAL stores")]
    UnknownPayloadType,
    /// The payload is larger than any statement.
    #[error("the payload is larger than a statement can be")]
    PayloadTooLarge,
    /// The envelope does not have exactly one signature. A record is signed
    /// by the node that wrote it and by nobody else, and an envelope with
    /// extra signatures would be a second spelling of the same record.
    #[error("the envelope does not carry exactly one signature")]
    SignatureCount,
    /// The envelope is not strict JSON of the envelope shape, or is not in
    /// canonical form.
    #[error("the envelope is not canonical JSON of the envelope shape")]
    Malformed,
    /// The envelope cannot be written as canonical JSON, or is too large.
    #[error("the envelope cannot be written as canonical JSON within the size limit")]
    Encode,
    /// The statement could not be read.
    #[error(transparent)]
    Statement(#[from] StatementError),
    /// The node's certificate chain was refused.
    #[error(transparent)]
    Chain(#[from] CertificateError),
    /// The certified key is not a node audit key.
    #[error("the certified key is not a node audit key")]
    WrongKeyClass,
    /// The certified key is not Ed25519.
    #[error("node audit keys are Ed25519 keys")]
    WrongAlgorithm,
    /// The envelope was signed by another key than the certified one.
    #[error("the record is signed by another key than the certified one")]
    UnknownKey,
    /// The signature does not verify.
    #[error("the signature does not verify")]
    BadSignature,
    /// The statement names another workload as its writer than the workload
    /// the key is certified for.
    #[error("the statement names another writer than the key's workload")]
    NodeMismatch,
    /// The statement's time is outside the validity of the key that signed it.
    #[error("the statement's time is outside the validity of its key")]
    OutsideKeyWindow,
    /// A high-impact statement signed under evaluation custody.
    #[error("a high-impact statement was signed under evaluation custody")]
    EvaluationCustody,
    /// The signature is good and the key is certified, for a workload that
    /// has no grant to write this kind of statement. The record says
    /// something only another service may say.
    #[error("the signing workload may not write this kind of statement")]
    WriterNotGranted,
}

impl RecordError {
    /// The reason a caller is given for a record that was refused.
    ///
    /// Problems with who signed and under what authority are not told
    /// apart: they all mean the record cannot be attributed.
    #[must_use]
    pub fn reason(&self) -> Reason {
        match self {
            Self::UnknownPayloadType => Reason::UnsupportedOperation,
            Self::PayloadTooLarge => Reason::TooLarge,
            Self::SignatureCount | Self::Malformed | Self::Statement(_) => Reason::MalformedRequest,
            Self::Encode => Reason::MalformedRequest,
            Self::EvaluationCustody => Reason::EvaluationKeyCustody,
            Self::Chain(_)
            | Self::WrongKeyClass
            | Self::WrongAlgorithm
            | Self::UnknownKey
            | Self::BadSignature
            | Self::NodeMismatch
            | Self::OutsideKeyWindow => Reason::Unauthenticated,
            // The same answer a replica gives a caller with no grant for the
            // kind.
            Self::WriterNotGranted => Reason::RouteForbidden,
        }
    }
}

/// The limits applied when a node certificate is read back from a replica's
/// own log: the size and shape a certificate may have when it is verified.
const STORED_CERTIFICATE_LIMITS: Limits = Limits::new(16 * 1024, 8, 200);

/// The instance of a workload that signed a record.
///
/// Every pod of one deployment has the same SPIFFE ID, so the ID alone does
/// not say which of them wrote a record. The instance is the pod the signing
/// key is certified for, where the certificate names one, and the key itself
/// where it does not. A pod that replaces its key between an intent and its
/// outcome is still the same writer; another pod of the same deployment is
/// not, and neither is another key with no pod named.
///
/// A value is made from a certified key. A replica that rebuilds its
/// indexes also makes one from the certificate of an entry on its own log,
/// which it verified before it wrote the entry, and from nothing else.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Writer {
    workload: SpiffeId,
    instance: Instance,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Instance {
    Pod(PodUid),
    Key(KeyId),
}

impl Writer {
    fn new(workload: SpiffeId, pod_uid: Option<PodUid>, key_id: KeyId) -> Self {
        Self {
            workload,
            instance: pod_uid.map_or(Instance::Key(key_id), Instance::Pod),
        }
    }

    /// The instance named by an independently verified certificate. This lets
    /// the Audit Ledger apply the same pod and key-rotation rules to receipts.
    #[must_use]
    pub fn of_certified(key: &CertifiedKey) -> Self {
        Self::new(key.subject().clone(), key.pod_uid().cloned(), key.key_id())
    }

    /// The workload the signing key is certified for.
    #[must_use]
    pub fn workload(&self) -> &SpiffeId {
        &self.workload
    }

    /// The pod the signing key is certified for, where its certificate
    /// names one.
    #[must_use]
    pub fn pod_uid(&self) -> Option<&PodUid> {
        match &self.instance {
            Instance::Pod(pod) => Some(pod),
            Instance::Key(_) => None,
        }
    }

    /// The key identifier distinguishing an unbound writer instance when its
    /// certificate names no pod.
    #[must_use]
    pub fn key_id(&self) -> Option<&KeyId> {
        match &self.instance {
            Instance::Pod(_) => None,
            Instance::Key(id) => Some(id),
        }
    }
}

/// A signed statement in its envelope, with the digest that identifies it.
///
/// The digest is the SHA-256 of the envelope's RFC 8785 canonical JSON, so it
/// does not depend on how the envelope was spelled when it arrived. Ed25519
/// signatures are deterministic, so re-signing a statement gives the same
/// record. Nothing in a record has been checked until
/// [`WalRecord::verify`] returns.
///
/// A record may carry the certificate chain of the key that signed it. The
/// chain is not part of the record's identity; it travels with the record
/// so that a replica can attribute it.
#[derive(Debug, Clone)]
pub struct WalRecord {
    envelope: Envelope,
    kind: StatementKind,
    bytes: Vec<u8>,
    digest: Sha256Digest,
    chain: Option<Arc<NodeChain>>,
}

impl PartialEq for WalRecord {
    /// Two records are equal when their digests are: the digest covers every
    /// byte of the envelope.
    fn eq(&self, other: &Self) -> bool {
        self.digest == other.digest
    }
}

impl Eq for WalRecord {}

impl WalRecord {
    /// Takes an envelope that has been received or read.
    ///
    /// The payload type is checked here, before the payload is read, and the
    /// envelope must carry exactly one signature. The signature is **not**
    /// checked: use [`WalRecord::verify`].
    ///
    /// # Errors
    /// Returns [`RecordError`] for a payload type the WAL does not store, a
    /// payload that is too large, a number of signatures other than one, or
    /// an envelope that cannot be written as canonical JSON.
    pub fn from_envelope(envelope: Envelope) -> Result<Self, RecordError> {
        let payload_type = envelope
            .payload_type
            .strip_suffix(TEST_PROFILE)
            .unwrap_or(&envelope.payload_type);
        let kind = StatementKind::from_payload_type(payload_type)
            .ok_or(RecordError::UnknownPayloadType)?;
        if envelope.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(RecordError::PayloadTooLarge);
        }
        if envelope.signatures.len() != 1 {
            return Err(RecordError::SignatureCount);
        }
        let bytes = canonical_bytes_of(&envelope).map_err(|_| RecordError::Encode)?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(RecordError::Encode);
        }
        let digest = sha256(&bytes);
        Ok(Self {
            envelope,
            kind,
            bytes,
            digest,
            chain: None,
        })
    }

    /// Reads a record from the bytes a replica stored, which are the
    /// envelope's canonical JSON.
    ///
    /// # Errors
    /// Returns [`RecordError`] when the bytes are not strict JSON of the
    /// envelope shape, are not the canonical spelling of it, or the envelope
    /// is refused by [`WalRecord::from_envelope`].
    pub fn from_stored_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let envelope: Envelope =
            parse_as(bytes, &ENVELOPE_LIMITS).map_err(|_| RecordError::Malformed)?;
        let record = Self::from_envelope(envelope)?;
        if record.bytes != bytes {
            return Err(RecordError::Malformed);
        }
        Ok(record)
    }

    /// Signs `statement` with `signer` and wraps it. The signer must be a
    /// node audit key; no check is made here that it is certified. A writer
    /// uses [`NodeSigner`], which checks.
    ///
    /// # Errors
    /// Returns [`RecordError`] when the statement cannot be written, when
    /// signing fails, or when the result is refused by
    /// [`WalRecord::from_envelope`].
    pub fn sign(statement: &Statement, signer: &dyn Signer) -> Result<Self, RecordError> {
        Self::sign_for(statement, signer, WalProfile::PRODUCTION)
    }

    fn sign_for(
        statement: &Statement,
        signer: &dyn Signer,
        profile: WalProfile,
    ) -> Result<Self, RecordError> {
        let payload = statement.canonical_payload()?;
        let normal = statement.kind().payload_type();
        let test_type;
        let payload_type = if profile.marks(statement) {
            test_type = format!("{normal}{TEST_PROFILE}");
            &test_type
        } else {
            normal
        };
        let envelope = dsse::sign(payload_type, &payload, &[signer])
            .map_err(|_: DsseError| RecordError::Encode)?;
        Self::from_envelope(envelope)
    }

    /// Attaches the certificate chain of the signing key.
    #[must_use]
    pub fn with_chain(mut self, chain: Arc<NodeChain>) -> Self {
        self.chain = Some(chain);
        self
    }

    /// The chain of the signing key, if the record carries one.
    #[must_use]
    pub fn chain(&self) -> Option<&Arc<NodeChain>> {
        self.chain.as_ref()
    }

    /// The envelope.
    #[must_use]
    pub fn envelope(&self) -> &Envelope {
        &self.envelope
    }

    /// The kind of statement, from the payload type.
    #[must_use]
    pub fn kind(&self) -> StatementKind {
        self.kind
    }

    /// The SHA-256 of the canonical envelope: the record's identity.
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// The canonical bytes of the envelope: what a replica stores.
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The identifier of the key the record claims to be signed by.
    ///
    /// The identifier is a question and not an answer: it proves nothing
    /// until the signature verifies under the key it resolves to.
    #[must_use]
    pub fn claimed_key_id(&self) -> Option<&KeyId> {
        self.envelope.signatures.first().map(|s| &s.keyid)
    }

    /// The writer named by the chain the record carries, read without
    /// verifying anything.
    ///
    /// This is for a replica rebuilding its indexes from its own log: every
    /// entry there was verified before it was written, so the certificate is
    /// read back and not judged again. It is not a way to trust a record that
    /// came from anywhere else; use [`WalRecord::verify_with_chain`] and
    /// [`VerifiedRecord::writer`].
    pub(crate) fn stored_writer(&self) -> Option<Writer> {
        let chain = self.chain.as_ref()?;
        let certificate: KeyCertificate =
            parse_as(&chain.node_certificate.payload, &STORED_CERTIFICATE_LIMITS).ok()?;
        let key_id = certificate.key.key_id();
        Some(Writer::new(
            certificate.subject,
            certificate.pod_uid,
            key_id,
        ))
    }

    /// Checks the record against a certified node audit key.
    ///
    /// The checks, in order: the key is a node audit key and Ed25519; the
    /// record claims this key; the signature verifies over the payload type
    /// and payload; the payload is a statement of the kind the payload type
    /// names, in canonical form; a statement that names its writer names the
    /// workload the key is certified for; the statement's time is inside the
    /// key's validity; and a high-impact statement is not signed under
    /// evaluation custody.
    ///
    /// The caller decides when the key was certified to be in force, by
    /// choosing the time it verified the chain for. A replica verifies at
    /// its own clock. A reader of old records verifies at the time the
    /// record claims, which this function then holds the record to.
    ///
    /// The chain the record carries, if it carries one, is not looked at
    /// here: `key` may have come from another. The writer of the result is
    /// the one `key` is certified for, whatever the chain says, and a store
    /// refuses a record whose chain names another
    /// ([`crate::StoreError::ChainOfAnotherWriter`]). Use
    /// [`WalRecord::verify_with_chain`] to get a record that carries the
    /// chain it was verified with.
    ///
    /// # Errors
    /// Returns [`RecordError`] naming the first check that failed.
    pub fn verify(&self, key: &CertifiedKey) -> Result<VerifiedRecord, RecordError> {
        self.verify_for(key, WalProfile::PRODUCTION)
    }

    pub(crate) fn matches_profile(&self, statement: &Statement, profile: WalProfile) -> bool {
        self.envelope.payload_type.ends_with(TEST_PROFILE) == profile.marks(statement)
    }

    pub(crate) fn verify_for(
        &self,
        key: &CertifiedKey,
        profile: WalProfile,
    ) -> Result<VerifiedRecord, RecordError> {
        if key.class() != WorkingKeyClass::NodeAudit {
            return Err(RecordError::WrongKeyClass);
        }
        if key.public_key().algorithm() != SignatureAlgorithm::Ed25519 {
            return Err(RecordError::WrongAlgorithm);
        }
        let key_id = key.key_id();
        if self.claimed_key_id() != Some(&key_id) {
            return Err(RecordError::UnknownKey);
        }
        let public: PublicKey = key.public_key().clone();
        let resolve = |id: &KeyId| (*id == key_id).then(|| public.clone());
        let verified = dsse::verify(&self.envelope, &resolve, MAX_PAYLOAD_BYTES)
            .map_err(|_| RecordError::BadSignature)?;
        let signed_type = verified.payload_type();
        let payload_type = signed_type
            .strip_suffix(TEST_PROFILE)
            .unwrap_or(signed_type);
        if !verified.is_signed_by(&key_id) || payload_type != self.kind.payload_type() {
            return Err(RecordError::BadSignature);
        }
        let statement = Statement::parse(self.kind, verified.payload())?;
        if !self.matches_profile(&statement, profile) {
            return Err(RecordError::EvaluationCustody);
        }
        check_attributable(&statement, key, profile)?;
        Ok(VerifiedRecord {
            record: self.clone(),
            statement,
            signer: key_id,
            writer: Writer::of_certified(key),
            custody: key.custody(),
        })
    }

    /// Verifies the writer's certificate chain at `as_of` and then the
    /// record against the key it certifies. This is what a reader of stored
    /// records calls with the chain the replica returned.
    ///
    /// The record that comes back carries `chain`, and not whatever chain
    /// this record arrived with: what was verified and what travels on are
    /// the same chain.
    ///
    /// # Errors
    /// Returns [`RecordError::Chain`] when the chain is refused, and every
    /// error of [`WalRecord::verify`].
    pub fn verify_with_chain(
        &self,
        chain: &NodeChain,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<VerifiedRecord, RecordError> {
        self.verify_with_chain_for(chain, roots, as_of, WalProfile::PRODUCTION)
    }

    /// As [`Self::verify_with_chain`], using an independently configured reader profile.
    ///
    /// # Errors
    /// Also rejects a mismatch between the signed record and the local profile.
    pub fn verify_with_chain_for(
        &self,
        chain: &NodeChain,
        roots: &TrustRoots,
        as_of: UnixMillis,
        profile: WalProfile,
    ) -> Result<VerifiedRecord, RecordError> {
        let key = verify_node_chain(chain, roots, as_of)?;
        let mut verified = self.verify_for(&key, profile)?;
        if verified.record.chain.as_deref() != Some(chain) {
            verified.record.chain = Some(Arc::new(chain.clone()));
        }
        Ok(verified)
    }

    /// Verifies a stored historical record and its attached [`NodeChain`]
    /// during replica-union reconciliation at `as_of`.
    ///
    /// Stored records outlive the short-lived working certificates that signed
    /// them, so the chain is verified against `roots` at the statement's signed
    /// timestamp (refusing statements dated more than 60 seconds ahead of
    /// `as_of`). The DSSE signature over that exact payload and
    /// `key.is_valid_at(statement.time())` are then verified, binding the
    /// timestamp cryptographically.
    ///
    /// # Errors
    /// Returns [`RecordError::Chain`] if the statement timestamp is more than
    /// 60 seconds ahead of `as_of` or the chain was not valid when the record
    /// was signed, and every error of [`WalRecord::verify`].
    pub fn verify_historical_with_chain(
        &self,
        chain: &NodeChain,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<VerifiedRecord, RecordError> {
        self.verify_historical_for(chain, roots, as_of, WalProfile::PRODUCTION)
    }

    pub(crate) fn verify_historical_for(
        &self,
        chain: &NodeChain,
        roots: &TrustRoots,
        as_of: UnixMillis,
        profile: WalProfile,
    ) -> Result<VerifiedRecord, RecordError> {
        let pre = Statement::parse(self.kind, &self.envelope.payload)?;
        let statement_time = pre.time();
        if statement_time > as_of.plus(std::time::Duration::from_secs(60)) {
            return Err(RecordError::Chain(
                tatarus_trust::CertificateError::IssuedInFuture,
            ));
        }
        let key = verify_node_chain(chain, roots, statement_time)?;
        let mut verified = self.verify_for(&key, profile)?;
        if verified.statement.time() != statement_time {
            return Err(RecordError::BadSignature);
        }
        if verified.record.chain.as_deref() != Some(chain) {
            verified.record.chain = Some(Arc::new(chain.clone()));
        }
        Ok(verified)
    }
}

/// Custody policy for one writer, replica, or reader. Ordinary constructors always
/// use production rules. Only evaluation deployments may opt in to ADR 0035.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WalProfile(bool);

impl WalProfile {
    /// Strict default. Evaluation keys cannot sign high-impact records.
    pub const PRODUCTION: Self = Self(false);

    /// Select the local profile using the deployment's pinned trust roots.
    ///
    /// # Errors
    /// Refuses the test exception on a hardware-custody deployment.
    pub fn for_deployment(roots: &TrustRoots, test_environment: bool) -> Result<Self, RecordError> {
        if test_environment && roots.custody() != KeyCustody::Evaluation {
            return Err(RecordError::EvaluationCustody);
        }
        Ok(Self(test_environment))
    }

    /// Whether this instance uses the isolated annotation rehearsal.
    #[must_use]
    pub const fn is_test_environment(self) -> bool {
        self.0
    }

    fn marks(self, statement: &Statement) -> bool {
        self.0 && statement.is_high_impact()
    }
}

// DSSE signs the payload type. An evaluation write cannot be re-labelled
// for a strict reader, even if the signing key is subsequently recertified.
const TEST_PROFILE: &str = ";profile=test-environment";

// Only an exact annotation grant and its approval-bound operation use this
// exception. The processor checks the three signatures, agent proof and
// ceremony. The token service and auditor join the records by operation.
fn annotation_record(statement: &Statement) -> bool {
    use tatarus_core::{GrantBound, GrantSelector};
    match statement {
        Statement::Intent(intent) => {
            intent.high_impact
                && intent.tool.as_str() == "annotate_record"
                && intent.approval_h.is_some()
                && intent.task_grant_digest.is_some()
                && intent.idempotency_key_digest.is_some()
        }
        Statement::TaskGrant(record) => {
            let clauses = &record.grant.subject.clauses;
            let Some(first) = clauses.first() else {
                return false;
            };
            let mut names = std::collections::BTreeSet::new();
            matches!(&first.selector, GrantSelector::Tool { tool, .. } if tool.as_str() == "annotate_record")
                && clauses.iter().all(|clause| {
                    clause.selector == first.selector
                        && matches!(clause.bound, GrantBound::Equals(_))
                        && names.insert(&clause.argument)
                })
        }
        Statement::Mint(mint) => {
            mint.kind == crate::statement::MintKind::Exchange
                && mint.operation_id.is_some()
                && mint.request_digest.is_some()
                && mint.approval_h.is_some()
        }
        Statement::ApprovalUse(_) => true,
        Statement::Outcome(_) | Statement::RevocationAccepted(_) => false,
    }
}

/// The rules about a statement and the key that signs it, shared by the
/// writer, which applies them before it signs, and the verifier.
fn check_attributable(
    statement: &Statement,
    key: &CertifiedKey,
    profile: WalProfile,
) -> Result<(), RecordError> {
    if let Some(node) = statement.node()
        && node != key.subject()
    {
        return Err(RecordError::NodeMismatch);
    }
    if !key.is_valid_at(statement.time()) {
        return Err(RecordError::OutsideKeyWindow);
    }
    if statement.is_high_impact() {
        let permitted = if profile.is_test_environment() {
            key.custody() == KeyCustody::Evaluation && annotation_record(statement)
        } else {
            key.custody().permits_high_impact()
        };
        if !permitted {
            return Err(RecordError::EvaluationCustody);
        }
    }
    Ok(())
}

/// A record whose signature checked out under a certified key, whose payload
/// was read as the statement its payload type names, and that is attributed
/// to the workload that signed it.
///
/// The fields are private: a value of this type can be made only by
/// [`WalRecord::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRecord {
    record: WalRecord,
    statement: Statement,
    signer: KeyId,
    writer: Writer,
    custody: KeyCustody,
}

impl VerifiedRecord {
    /// The record.
    #[must_use]
    pub fn record(&self) -> &WalRecord {
        &self.record
    }

    /// The record's digest.
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        self.record.digest()
    }

    /// The statement.
    #[must_use]
    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    /// The statement, by value.
    #[must_use]
    pub fn into_statement(self) -> Statement {
        self.statement
    }

    /// The record's digest, its writer and its statement, by value.
    pub(crate) fn into_attested(self) -> (Sha256Digest, Writer, Statement) {
        (self.record.digest(), self.writer, self.statement)
    }

    /// The key that signed.
    #[must_use]
    pub fn signer_key_id(&self) -> &KeyId {
        &self.signer
    }

    /// The workload the signing key is certified for.
    #[must_use]
    pub fn subject(&self) -> &SpiffeId {
        self.writer.workload()
    }

    /// The instance of that workload that signed: see [`Writer`].
    #[must_use]
    pub fn writer(&self) -> &Writer {
        &self.writer
    }

    /// The custody of the signing key's chain of trust.
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.custody
    }
}

// ---- The writer's side ----------------------------------------------------

/// Why a writer would not sign a statement.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignerError {
    /// The certificate chain was refused.
    #[error(transparent)]
    Chain(#[from] CertificateError),
    /// The chain certifies another key than the signer holds.
    #[error("the certificate chain is for another key than the signer's")]
    KeyMismatch,
    /// The certified key is not Ed25519.
    #[error("node audit keys are Ed25519 keys")]
    WrongAlgorithm,
    /// The chain claims hardware custody for a key that is not held in hardware.
    #[error(
        "the certificate chain claims hardware custody, but this node's key can be copied; such a \
         key may sign only under evaluation custody"
    )]
    CustodyClaim,
    /// The key is not in force at the time of signing.
    #[error("the signing key is not in force")]
    KeyNotInForce,
    /// The statement names another writer than this node.
    #[error("the statement names another writer than this node")]
    NodeMismatch,
    /// A high-impact statement under evaluation custody.
    #[error("a high-impact statement may not be signed under evaluation custody")]
    EvaluationCustody,
    /// The statement could not be written or signed.
    #[error(transparent)]
    Record(#[from] RecordError),
}

impl SignerError {
    /// The reason the caller of the node is given when nothing could be
    /// recorded: evaluation custody is its own refusal, and everything else
    /// is a record that cannot be made, which is an outage.
    #[must_use]
    pub fn reason(&self) -> Reason {
        match self {
            Self::EvaluationCustody => Reason::EvaluationKeyCustody,
            Self::Record(RecordError::EvaluationCustody) => Reason::EvaluationKeyCustody,
            Self::Chain(_)
            | Self::KeyMismatch
            | Self::WrongAlgorithm
            | Self::CustodyClaim
            | Self::KeyNotInForce
            | Self::NodeMismatch
            | Self::Record(_) => Reason::RecordUnavailable,
        }
    }
}

/// A node's audit key together with the certificate chain that vouches for
/// it. A writer signs through this and not with the bare key, so that it
/// never signs what a replica would refuse.
pub struct NodeSigner {
    profile: WalProfile,
    signer: Arc<dyn Signer>,
    certified: CertifiedKey,
    writer: Writer,
    chain: Arc<NodeChain>,
}

impl std::fmt::Debug for NodeSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSigner")
            .field("subject", self.certified.subject())
            .field("key_id", &self.certified.key_id())
            .finish_non_exhaustive()
    }
}

impl NodeSigner {
    /// Verifies `chain` against the pinned `roots` at `now` and checks that
    /// it certifies `signer`'s key, which this process holds in `held_in`.
    ///
    /// Hardware custody tells every verifier that the key cannot be copied,
    /// and verifiers accept high-impact records on the strength of it. Only
    /// the process that opened the key knows whether that is so: pass
    /// [`KeyCustody::Evaluation`] for a key read from a file.
    ///
    /// # Errors
    /// Returns [`SignerError`] when the chain is refused, certifies another
    /// key than `signer`'s, certifies a key that is not Ed25519, or claims
    /// hardware custody for a key held in evaluation custody.
    pub fn new(
        signer: Arc<dyn Signer>,
        held_in: KeyCustody,
        chain: NodeChain,
        roots: &TrustRoots,
        now: UnixMillis,
    ) -> Result<Self, SignerError> {
        let certified = verify_node_chain(&chain, roots, now)?;
        if certified.public_key().algorithm() != SignatureAlgorithm::Ed25519 {
            return Err(SignerError::WrongAlgorithm);
        }
        if *certified.public_key() != signer.public_key() {
            return Err(SignerError::KeyMismatch);
        }
        if certified.custody() == KeyCustody::Hardware && held_in != KeyCustody::Hardware {
            return Err(SignerError::CustodyClaim);
        }
        let writer = Writer::of_certified(&certified);
        Ok(Self {
            signer,
            certified,
            writer,
            chain: Arc::new(chain),
            profile: WalProfile::PRODUCTION,
        })
    }

    /// Scope the custody policy to this signer. Other signers retain their own policy.
    #[must_use]
    pub fn with_profile(mut self, profile: WalProfile) -> Self {
        self.profile = profile;
        self
    }

    /// The workload the key is certified for.
    #[must_use]
    pub fn subject(&self) -> &SpiffeId {
        self.certified.subject()
    }

    /// The instance of the workload a replica takes the records this signs
    /// to be from: see [`Writer`]. Two signers of one node are the same
    /// writer when their certificates name the same pod, and are not when
    /// they name none.
    #[must_use]
    pub fn writer(&self) -> &Writer {
        &self.writer
    }

    /// The custody of the key's chain of trust.
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.certified.custody()
    }

    /// The first moment the key may no longer be used. A node renews its key
    /// before this.
    #[must_use]
    pub fn not_after(&self) -> UnixMillis {
        self.certified.not_after()
    }

    /// Whether the certified key is valid at `at`.
    #[must_use]
    pub fn is_valid_at(&self, at: UnixMillis) -> bool {
        self.certified.is_valid_at(at)
    }

    /// Signs `statement`, which must be one a replica would accept from this
    /// node now. The record carries the node's chain.
    ///
    /// # Errors
    /// Returns [`SignerError`] when the key is not in force at the clock's
    /// time, when the statement names another writer than this node, when
    /// the statement falls outside this signer's custody profile, or when
    /// signing fails.
    pub fn sign(&self, statement: &Statement, clock: &dyn Clock) -> Result<WalRecord, SignerError> {
        if !self.certified.is_valid_at(clock.now()) {
            return Err(SignerError::KeyNotInForce);
        }
        match check_attributable(statement, &self.certified, self.profile) {
            Ok(()) => {}
            Err(RecordError::NodeMismatch) => return Err(SignerError::NodeMismatch),
            Err(RecordError::EvaluationCustody) => return Err(SignerError::EvaluationCustody),
            Err(RecordError::OutsideKeyWindow) => return Err(SignerError::KeyNotInForce),
            Err(other) => return Err(SignerError::Record(other)),
        }
        let record = WalRecord::sign_for(statement, self.signer.as_ref(), self.profile)?;
        Ok(record.with_chain(self.chain.clone()))
    }
}
