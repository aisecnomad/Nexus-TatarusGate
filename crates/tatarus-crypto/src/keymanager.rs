//! The key manager interface.
//!
//! A deployment has a small set of long-lived keys from which everything
//! else descends: asymmetric *root keys* that sign, and symmetric
//! *derivation masters* from which working keys are derived. The key manager
//! holds them. In production it is a hardware security module or a managed
//! service backed by one; for evaluation it is the software key store in
//! [`keystore`](crate::keystore).
//!
//! The interface is built so that neither kind of key can leave:
//!
//! * A root key can be asked for its public key and asked to sign. There is
//!   no operation that returns it.
//! * A derivation master can only be asked to derive. The derived key is
//!   returned; the master is not.
//!
//! # Who is asking
//!
//! Every operation is performed on behalf of one workload, and the key
//! manager checks it against an [`AccessPolicy`] in which each key is usable
//! by exactly one workload identity. There are two layers:
//!
//! * [`KeyManager`] is the **backend contract**. Its methods take the
//!   calling workload explicitly, because a backend (a hardware module's
//!   client, the software store) has no identity of its own to check. It is
//!   what a key manager *implements*.
//! * [`KeyHandle`] is what application code **uses**. Whoever wires the
//!   process builds one with [`KeyHandle::bind`], once, from the identity
//!   the workload was attested with, and hands it on. The handle carries
//!   that identity into every call, so code holding a handle cannot name
//!   another caller: there is no parameter for one. A service that needs the
//!   issuer key takes a `KeyHandle`, not a `&dyn KeyManager` and a
//!   `SpiffeId`.
//!
//! The per-call methods of [`KeyManager`] remain public because a backend
//! implements them and because some callers in the workspace still use them
//! directly; those are listed in `docs/kernel/known-limits.md` under the
//! `tatarus-crypto` entries. New code must not call them: it takes a handle.
//! They are not marked `#[deprecated]` only because the crates that still
//! call them build with every warning denied and are owned elsewhere; once
//! they have moved, the methods become `pub(crate)` or deprecated.
//!
//! # Custody is attested, not reported
//!
//! [`KeyManager::custody`] is what a key manager says about itself. A
//! verifier that decides whether high-impact work is permitted must not act
//! on that word; it acts on a [`CustodyAttestation`]: a statement of
//! (custody class, key identifier, expiry) signed by a root key of the
//! deployment, which the verifier checks under the root public key it has
//! pinned. The result of that check is a [`VerifiedCustody`], the only type
//! whose [`permits_high_impact`](VerifiedCustody::permits_high_impact) a
//! consumer may read. The software key store signs only
//! [`KeyCustody::Evaluation`] attestations: it holds no root that a verifier
//! pins as hardware, and its code has no path that writes anything else.
//!
//! # Derivation is a capability
//!
//! A hardware module or a cloud key service signs and unwraps; it does not
//! run HKDF with caller-chosen `info`. [`KeyManager::derive`] is therefore
//! optional: the default refuses with [`KeyManagerError::NoDerivation`], and
//! only a backend that can derive overrides it. The software store does, with
//! HKDF-SHA-256. See the method for how a hardware-wrapped master plugs in.
//!
//! # Synchronous by design
//!
//! The trait is synchronous and runtime-agnostic. This crate has no async
//! runtime dependency and must not grow one, and an `async fn` in a trait
//! object needs a boxed future and an executor to drive it. A backend that
//! talks to a remote service is a blocking boundary: it performs the call on
//! its own thread or runtime and returns, and the binary that embeds it
//! wraps the handle in its runtime's blocking adapter (`spawn_blocking` or
//! the like). A root operation is rare and small (a few signatures a second
//! at most; derivations are cached by their callers per epoch), so a blocking
//! call costs less than a runtime dependency in the one crate every other
//! crate depends on. A boxed-future variant (`Pin<Box<dyn Future + Send>>`
//! using only `std`) was considered and rejected: it would make every
//! synchronous caller (certificate issuance, checkpoint countersignature)
//! async for no benefit, and the trait would still need a runtime somewhere
//! to drive it.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tatarus_core::{KeyCustody, KeyId, SpiffeId, UnixMillis};

use crate::framing::frame_fields;
use crate::secret::Secret;
use crate::sig::{PublicKey, SignError, SignatureAlgorithm, Signer};

/// The root signing keys of a deployment. All are ES256.
///
/// The names are stable: they appear in configuration, in the key store's
/// file names and in audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootKeyClass {
    /// Certifies the working keys that sign delegation tokens.
    Issuer,
    /// Signs revocation lists.
    Revocation,
    /// Signs freshness statements.
    Freshness,
    /// Signs enrolment credentials for nodes and enforcement points.
    Enrolment,
    /// Signs checkpoints of the transparency ledger.
    LedgerCheckpoint,
    /// Signs agent cards.
    AgentCard,
}

impl RootKeyClass {
    /// Every class, for code that must cover all of them.
    pub const ALL: [Self; 6] = [
        Self::Issuer,
        Self::Revocation,
        Self::Freshness,
        Self::Enrolment,
        Self::LedgerCheckpoint,
        Self::AgentCard,
    ];

    /// The stable snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Issuer => "issuer",
            Self::Revocation => "revocation",
            Self::Freshness => "freshness",
            Self::Enrolment => "enrolment",
            Self::LedgerCheckpoint => "ledger_checkpoint",
            Self::AgentCard => "agent_card",
        }
    }
}

impl fmt::Display for RootKeyClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The symmetric masters from which working keys are derived.
///
/// The names are stable: they appear in configuration, in the key store's
/// file names, in audit records and in the derivation labels, so renaming
/// one changes every key derived from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DerivationMaster {
    /// Keys for the keyed hashes of tool-call arguments.
    ArgumentHash,
    /// Keys that seal session state.
    SessionSeal,
    /// Keys for approval codes.
    ApprovalCode,
    /// Keys for the mapping from people to pseudonymous subject handles.
    SubjectMap,
}

impl DerivationMaster {
    /// Every master, for code that must cover all of them.
    pub const ALL: [Self; 4] = [
        Self::ArgumentHash,
        Self::SessionSeal,
        Self::ApprovalCode,
        Self::SubjectMap,
    ];

    /// The stable snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArgumentHash => "argument_hash",
            Self::SessionSeal => "session_seal",
            Self::ApprovalCode => "approval_code",
            Self::SubjectMap => "subject_map",
        }
    }
}

impl fmt::Display for DerivationMaster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a key manager did not perform an operation.
///
/// The variants say nothing about the key or the message, so they are safe
/// to log and to return to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyManagerError {
    /// The caller is not the workload this key is assigned to.
    #[error("the caller may not use this key")]
    AccessDenied,
    /// The key manager cannot be reached or is not ready. The caller must
    /// fail the operation it wanted the key for; there is no fallback key.
    #[error("the key manager is unavailable")]
    Unavailable,
    /// The key manager failed to carry out the operation.
    #[error("the key manager failed to perform the operation")]
    Failed,
    /// This key manager has no derivation capability: it holds no derivation
    /// masters, or holds them where HKDF cannot be run. The caller must fail
    /// the operation; there is no local fallback.
    #[error("the key manager does not derive keys")]
    NoDerivation,
}

/// Which workload may use which key: exactly one identity per key.
///
/// The fields are public so a deployment can state its policy in
/// configuration; a field cannot be left out, so no key is ever usable by
/// "anyone". The same identity may be given more than one key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessPolicy {
    /// May sign with [`RootKeyClass::Issuer`].
    pub issuer: SpiffeId,
    /// May sign with [`RootKeyClass::Revocation`].
    pub revocation: SpiffeId,
    /// May sign with [`RootKeyClass::Freshness`].
    pub freshness: SpiffeId,
    /// May sign with [`RootKeyClass::Enrolment`].
    pub enrolment: SpiffeId,
    /// May sign with [`RootKeyClass::LedgerCheckpoint`].
    pub ledger_checkpoint: SpiffeId,
    /// May sign with [`RootKeyClass::AgentCard`].
    pub agent_card: SpiffeId,
    /// May derive from [`DerivationMaster::ArgumentHash`].
    pub argument_hash: SpiffeId,
    /// May derive from [`DerivationMaster::SessionSeal`].
    pub session_seal: SpiffeId,
    /// May derive from [`DerivationMaster::ApprovalCode`].
    pub approval_code: SpiffeId,
    /// May derive from [`DerivationMaster::SubjectMap`].
    pub subject_map: SpiffeId,
}

impl AccessPolicy {
    /// The one workload that may sign with the root key of `class`.
    #[must_use]
    pub fn root_user(&self, class: RootKeyClass) -> &SpiffeId {
        match class {
            RootKeyClass::Issuer => &self.issuer,
            RootKeyClass::Revocation => &self.revocation,
            RootKeyClass::Freshness => &self.freshness,
            RootKeyClass::Enrolment => &self.enrolment,
            RootKeyClass::LedgerCheckpoint => &self.ledger_checkpoint,
            RootKeyClass::AgentCard => &self.agent_card,
        }
    }

    /// The one workload that may derive from `master`.
    #[must_use]
    pub fn master_user(&self, master: DerivationMaster) -> &SpiffeId {
        match master {
            DerivationMaster::ArgumentHash => &self.argument_hash,
            DerivationMaster::SessionSeal => &self.session_seal,
            DerivationMaster::ApprovalCode => &self.approval_code,
            DerivationMaster::SubjectMap => &self.subject_map,
        }
    }

    /// Whether `caller` may sign with the root key of `class`.
    #[must_use]
    pub fn permits_root(&self, class: RootKeyClass, caller: &SpiffeId) -> bool {
        self.root_user(class) == caller
    }

    /// Whether `caller` may derive from `master`.
    #[must_use]
    pub fn permits_master(&self, master: DerivationMaster, caller: &SpiffeId) -> bool {
        self.master_user(master) == caller
    }
}

/// The domain label under which custody attestations are signed. It is the
/// first framed field of the signed message, so an attestation can never be
/// mistaken for a certificate, a checkpoint or any other thing a root signs,
/// all of which are DSSE pre-authentication encodings and start otherwise.
const CUSTODY_ATTESTATION_LABEL: &[u8] = b"tatarusgate/v1/custody-attestation";

/// A root key's signed statement of where a key is held.
///
/// The signed message is the length-framed list (label, custody name, key
/// identifier, `not_after` as eight big-endian bytes of the millisecond
/// count), so no field can borrow bytes from its neighbour. The signature is
/// ES256 over that message by the root named in `attester`, and
/// [`verify`](Self::verify) checks it under the public key a verifier has
/// pinned for that root. Nothing in a value of this type has been checked;
/// trust comes only from [`VerifiedCustody`].
///
/// The software key store produces only [`KeyCustody::Evaluation`]
/// attestations. An attestation of hardware custody is therefore a claim
/// that only a key held in hardware, and pinned as such, can sign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyAttestation {
    /// Where the key named by `key_id` is held.
    pub custody: KeyCustody,
    /// The key whose custody is attested.
    pub key_id: KeyId,
    /// The first moment the attestation no longer holds. A deployment
    /// re-attests before this; a verifier at or past it refuses.
    pub not_after: UnixMillis,
    /// The identifier of the root key that signed. A verifier uses it only
    /// to choose among the roots it has pinned; the signature decides.
    pub attester: KeyId,
    /// The 64-byte `r || s` ES256 signature over
    /// [`signed_message`](Self::signed_message).
    #[serde(with = "signature_b64")]
    pub signature: Vec<u8>,
}

/// Base64url without padding for the signature field, through this crate's
/// strict decoder.
mod signature_b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::b64::{b64url_decode_strict, b64url_encode};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64url_encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        b64url_decode_strict(&text).map_err(serde::de::Error::custom)
    }
}

impl CustodyAttestation {
    /// The bytes a root signs to attest that `key_id` is held in `custody`
    /// until `not_after`.
    #[must_use]
    pub fn signed_message(custody: KeyCustody, key_id: &KeyId, not_after: UnixMillis) -> Vec<u8> {
        frame_fields(&[
            CUSTODY_ATTESTATION_LABEL,
            custody.as_str().as_bytes(),
            key_id.as_str().as_bytes(),
            &not_after.as_millis().to_be_bytes(),
        ])
    }

    /// Checks the attestation under `root`, the public key the verifier has
    /// pinned for the root that `attester` names, at time `at`.
    ///
    /// # Errors
    /// Returns [`CustodyError::UnknownAttester`] when `root` is not the key
    /// `attester` names, [`CustodyError::NotEs256`] when `root` is not a
    /// P-256 key, [`CustodyError::BadSignature`] when the signature does not
    /// verify over the attested fields (which is what a forged custody class
    /// produces), and [`CustodyError::Expired`] when `at` is at or past
    /// `not_after`. The signature is checked before the time, so an attacker
    /// learns nothing about the clock from an attestation they cannot sign.
    pub fn verify(
        &self,
        root: &PublicKey,
        at: UnixMillis,
    ) -> Result<VerifiedCustody, CustodyError> {
        if root.key_id() != self.attester {
            return Err(CustodyError::UnknownAttester);
        }
        if root.algorithm() != SignatureAlgorithm::Es256 {
            return Err(CustodyError::NotEs256);
        }
        let message = Self::signed_message(self.custody, &self.key_id, self.not_after);
        root.verify(&message, &self.signature)
            .map_err(|_| CustodyError::BadSignature)?;
        if at >= self.not_after {
            return Err(CustodyError::Expired);
        }
        Ok(VerifiedCustody {
            custody: self.custody,
            key_id: self.key_id.clone(),
            not_after: Some(self.not_after),
        })
    }
}

/// Why a custody attestation was refused. No variant carries data from the
/// attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CustodyError {
    /// The root key offered is not the one the attestation names.
    #[error("the attestation was not signed by the offered root")]
    UnknownAttester,
    /// Root keys are ES256; the key offered is not a P-256 key.
    #[error("a custody attestation is signed by an ES256 root")]
    NotEs256,
    /// The signature does not verify over the attested fields.
    #[error("the custody attestation's signature does not verify")]
    BadSignature,
    /// The attestation is past its `not_after`.
    #[error("the custody attestation has expired")]
    Expired,
}

/// A custody that a verifier established, and the only type from which a
/// consumer may read whether high-impact work is permitted.
///
/// There are two ways to obtain one:
///
/// * [`CustodyAttestation::verify`]: the custody was signed by a root the
///   verifier pins. This is the form the key manager interface produces.
/// * [`VerifiedCustody::of_verified_chain`]: the custody was read from a
///   certificate chain whose every certificate verified under the pinned
///   roots, by the verifier of such chains (`tatarus-trust`). The custody in
///   those certificates was written by the issuer from the key manager's
///   word, and this constructor exists so that the consumer of a chain's
///   custody goes through this type too; the structural fix, for the issuer
///   to demand an attestation before it writes hardware custody into a
///   certificate, is recorded in `docs/kernel/known-limits.md`.
///
/// Anything without one of these is [`unattested`](Self::unattested), which
/// is evaluation custody and permits nothing high-impact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCustody {
    custody: KeyCustody,
    key_id: KeyId,
    not_after: Option<UnixMillis>,
}

impl VerifiedCustody {
    /// The custody of a key for which no attestation was offered: evaluation.
    #[must_use]
    pub fn unattested(key_id: KeyId) -> Self {
        Self {
            custody: KeyCustody::Evaluation,
            key_id,
            not_after: None,
        }
    }

    /// A custody read from a certificate chain that verified under pinned
    /// roots. Only the verifier of such chains should call this; see the
    /// type documentation.
    #[must_use]
    pub fn of_verified_chain(custody: KeyCustody, key_id: KeyId) -> Self {
        Self {
            custody,
            key_id,
            not_after: None,
        }
    }

    /// The attested custody.
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.custody
    }

    /// The key whose custody this is.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// When the attestation lapses, where it came from a signed attestation.
    #[must_use]
    pub fn not_after(&self) -> Option<UnixMillis> {
        self.not_after
    }

    /// Whether a deployment with this custody may do high-impact work. Only
    /// verified hardware custody does.
    #[must_use]
    pub fn permits_high_impact(&self) -> bool {
        self.custody.permits_high_impact()
    }
}

/// The holder of a deployment's root keys and derivation masters: the
/// contract a backend implements. Application code uses a [`KeyHandle`].
///
/// Implementations must keep these promises:
///
/// * No operation returns or logs a root private key or a master.
/// * `sign_with_root`, `derive` and `attest_custody` refuse, with
///   [`KeyManagerError::AccessDenied`], any caller that is not the one
///   workload assigned to the key, and do so before touching the key.
/// * Root keys are ES256. `sign_with_root` returns the 64-byte `r || s`
///   signature.
/// * `derive`, where it is offered, is a deterministic function of the
///   master and `info`, so every replica that asks with the same `info`
///   gets the same key. Different `info` lists give unrelated keys: `info`
///   is a list of fields, and an implementation must bind the boundaries
///   between them (as [`frame_fields`] does), so
///   `["ab", "c"]` and `["a", "bc"]` are different derivations.
/// * `attest_custody` signs the custody the keys really have. A backend
///   whose keys are in software signs [`KeyCustody::Evaluation`] and nothing
///   else.
/// * When the key manager cannot answer, the operation fails. Nothing falls
///   back to a local or default key.
pub trait KeyManager: Send + Sync {
    /// Where the keys live, as the key manager reports it. This is the
    /// backend's own word: a verifier acts on a [`CustodyAttestation`]
    /// instead, and an issuer writes this value into what it signs only
    /// because the issuer holds the same root that would sign the
    /// attestation.
    fn custody(&self) -> KeyCustody;

    /// The public key of the root key of `class`. Public keys are not
    /// access-controlled.
    ///
    /// # Errors
    /// Returns [`KeyManagerError`] when the key manager cannot answer.
    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError>;

    /// Signs `message` with the root key of `class` on behalf of `caller`.
    ///
    /// This is the backend form. Application code calls
    /// [`KeyHandle::sign_with_root`], which supplies the caller.
    ///
    /// # Errors
    /// Returns [`KeyManagerError::AccessDenied`] when `caller` is not the
    /// workload assigned to the key, and the other variants when the key
    /// manager cannot sign.
    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError>;

    /// Derives a 32-byte key from `master` on behalf of `caller`, where this
    /// key manager offers derivation.
    ///
    /// `info` says what the key is for: typically the node or pool, the
    /// tenant and the rotation epoch. The caller chooses the epoch; this
    /// crate reads no clock.
    ///
    /// Derivation is a capability a backend may not have. The default
    /// refuses with [`KeyManagerError::NoDerivation`]; a hardware module or
    /// a cloud key service that only signs and unwraps leaves it at that,
    /// and the software store overrides it with HKDF-SHA-256. A hardware
    /// deployment that needs derived keys plugs in like this: the master is
    /// generated inside the module and exported once, wrapped under a
    /// module key (AES key wrap or RSA-OAEP, as the module offers); the
    /// backend holds only the wrapped blob and asks the module to unwrap it
    /// into process memory at start-up, into a [`Secret`] that is erased on
    /// drop; it then runs HKDF locally, exactly as the software store does,
    /// and overrides this method. Such a deployment's custody is still
    /// whatever the roots' is: the masters are working secrets, not roots,
    /// and a master that was ever in process memory is what the derived
    /// keys inherit, which the deployment's threat model must accept.
    ///
    /// # Errors
    /// Returns [`KeyManagerError::NoDerivation`] when this key manager does
    /// not derive, [`KeyManagerError::AccessDenied`] when `caller` is not
    /// the workload assigned to the master, and the other variants when the
    /// key manager cannot derive.
    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        let _ = (master, caller, info);
        Err(KeyManagerError::NoDerivation)
    }

    /// Signs an attestation that the root key of `class` is held in this
    /// key manager's custody until `not_after`, with that same root, on
    /// behalf of `caller`.
    ///
    /// The default signs [`KeyManager::custody`] over the root's own key
    /// identifier. A backend overrides this only to be stricter; the
    /// software store does, to make its evaluation-only attestation
    /// independent of anything that could override `custody`.
    ///
    /// # Errors
    /// Returns [`KeyManagerError::AccessDenied`] when `caller` is not the
    /// workload assigned to the root, and the other variants when the key
    /// manager cannot sign.
    fn attest_custody(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        not_after: UnixMillis,
    ) -> Result<CustodyAttestation, KeyManagerError> {
        attest_with_root(self, class, caller, self.custody(), not_after)
    }
}

/// Signs an attestation of `custody` over the root key of `class` with that
/// root. Shared by the trait default and by backends that fix the custody.
pub(crate) fn attest_with_root<M: KeyManager + ?Sized>(
    manager: &M,
    class: RootKeyClass,
    caller: &SpiffeId,
    custody: KeyCustody,
    not_after: UnixMillis,
) -> Result<CustodyAttestation, KeyManagerError> {
    let key_id = manager.root_public_key(class)?.key_id();
    let message = CustodyAttestation::signed_message(custody, &key_id, not_after);
    let signature = manager.sign_with_root(class, caller, &message)?;
    Ok(CustodyAttestation {
        custody,
        key_id: key_id.clone(),
        not_after,
        attester: key_id,
        signature,
    })
}

/// A key manager bound to the one workload that uses it.
///
/// This is the type application code takes. It is built once, by the code
/// that wires the process, from the identity the workload was attested with
/// ([`KeyHandle::bind`]); after that no call names a caller, so nothing that
/// holds a handle can act as another workload. The access policy is still
/// applied by the key manager on every call: binding grants nothing, it only
/// fixes who is asking.
///
/// The handle is cheap to clone and shares the key manager.
#[derive(Clone)]
pub struct KeyHandle {
    manager: Arc<dyn KeyManager>,
    caller: SpiffeId,
}

impl KeyHandle {
    /// Binds `manager` to `caller`, the identity of this workload.
    ///
    /// Call this where the process is assembled, with the SPIFFE ID of the
    /// workload identity the process runs under, and hand the handle to the
    /// code that needs keys. Code that builds a handle for an identity it
    /// was not attested with defeats the access policy exactly as passing a
    /// false caller did; the difference is that there is now one place to
    /// review.
    #[must_use]
    pub fn bind(manager: Arc<dyn KeyManager>, caller: SpiffeId) -> Self {
        Self { manager, caller }
    }

    /// The workload this handle acts as.
    #[must_use]
    pub fn caller(&self) -> &SpiffeId {
        &self.caller
    }

    /// The key manager's own word on where its keys live. For a decision,
    /// verify an attestation from [`attest_custody`](Self::attest_custody).
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.manager.custody()
    }

    /// The public key of the root key of `class`.
    ///
    /// # Errors
    /// Returns [`KeyManagerError`] when the key manager cannot answer.
    pub fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        self.manager.root_public_key(class)
    }

    /// Signs `message` with the root key of `class` as this workload.
    ///
    /// # Errors
    /// Returns [`KeyManagerError::AccessDenied`] when this workload is not
    /// assigned the key, and the other variants when the key manager cannot
    /// sign.
    pub fn sign_with_root(
        &self,
        class: RootKeyClass,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        self.manager.sign_with_root(class, &self.caller, message)
    }

    /// Derives a 32-byte key from `master` as this workload. See
    /// [`KeyManager::derive`] for the meaning of `info` and for which key
    /// managers derive.
    ///
    /// # Errors
    /// Returns [`KeyManagerError::NoDerivation`] when the key manager does
    /// not derive, [`KeyManagerError::AccessDenied`] when this workload is
    /// not assigned the master, and the other variants when it cannot
    /// derive.
    pub fn derive(
        &self,
        master: DerivationMaster,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        self.manager.derive(master, &self.caller, info)
    }

    /// Signs an attestation of the custody of the root key of `class`, valid
    /// until `not_after`, as this workload.
    ///
    /// # Errors
    /// Returns [`KeyManagerError::AccessDenied`] when this workload is not
    /// assigned the root, and the other variants when the key manager cannot
    /// sign.
    pub fn attest_custody(
        &self,
        class: RootKeyClass,
        not_after: UnixMillis,
    ) -> Result<CustodyAttestation, KeyManagerError> {
        self.manager.attest_custody(class, &self.caller, not_after)
    }

    /// The root key of `class`, as a [`Signer`] acting for this workload.
    ///
    /// # Errors
    /// Returns [`KeyManagerError`] when the key manager cannot give the
    /// public key.
    pub fn root_signer(&self, class: RootKeyClass) -> Result<RootSigner<'_>, KeyManagerError> {
        RootSigner::new(self.manager.as_ref(), class, &self.caller)
    }
}

impl fmt::Debug for KeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyHandle")
            .field("caller", &self.caller.as_str())
            .field("custody", &self.manager.custody().as_str())
            .finish_non_exhaustive()
    }
}

/// A root key of a key manager, used on behalf of one caller, as a
/// [`Signer`].
///
/// This lets [`dsse::sign`](crate::dsse::sign) and
/// [`jws::sign_compact`](crate::jws::sign_compact) sign with a key that never
/// leaves the key manager. Building one does not grant anything: every
/// signature is still checked against the access policy by the key manager.
/// Application code obtains one from [`KeyHandle::root_signer`].
pub struct RootSigner<'a> {
    manager: &'a dyn KeyManager,
    class: RootKeyClass,
    caller: &'a SpiffeId,
    public: PublicKey,
}

impl<'a> RootSigner<'a> {
    /// Binds the root key of `class` and the calling workload.
    ///
    /// This is the per-call form, for backends and for the callers that
    /// have not yet moved to a [`KeyHandle`]; new code calls
    /// [`KeyHandle::root_signer`].
    ///
    /// # Errors
    /// Returns [`KeyManagerError`] when the key manager cannot give the
    /// public key.
    pub fn new(
        manager: &'a dyn KeyManager,
        class: RootKeyClass,
        caller: &'a SpiffeId,
    ) -> Result<Self, KeyManagerError> {
        let public = manager.root_public_key(class)?;
        Ok(Self {
            manager,
            class,
            caller,
            public,
        })
    }

    /// The class of the root key.
    #[must_use]
    pub fn class(&self) -> RootKeyClass {
        self.class
    }
}

impl Signer for RootSigner<'_> {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.public.algorithm()
    }

    fn key_id(&self) -> KeyId {
        self.public.key_id()
    }

    fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.manager
            .sign_with_root(self.class, self.caller, message)
            .map_err(|error| match error {
                KeyManagerError::AccessDenied => SignError::Denied,
                KeyManagerError::Unavailable => SignError::Unavailable,
                KeyManagerError::Failed | KeyManagerError::NoDerivation => SignError::Failed,
            })
    }
}

impl fmt::Debug for RootSigner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootSigner")
            .field("class", &self.class.as_str())
            .field("caller", &self.caller.as_str())
            .field("key_id", &self.public.key_id().as_str())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sig::SigningKey;

    pub(crate) fn spiffe(name: &str) -> SpiffeId {
        SpiffeId::parse(&format!(
            "spiffe://eval.example/ns/tatarus-system/sa/{name}"
        ))
        .unwrap()
    }

    /// A policy in which every key has its own workload.
    pub(crate) fn policy() -> AccessPolicy {
        AccessPolicy {
            issuer: spiffe("issuer"),
            revocation: spiffe("revocation"),
            freshness: spiffe("freshness"),
            enrolment: spiffe("enrolment"),
            ledger_checkpoint: spiffe("ledger"),
            agent_card: spiffe("registry"),
            argument_hash: spiffe("gateway-hash"),
            session_seal: spiffe("gateway-session"),
            approval_code: spiffe("approvals"),
            subject_map: spiffe("subject-map"),
        }
    }

    /// A key manager over one in-memory ES256 key for every class, with no
    /// derivation and the custody it is told to report. It is the shape of
    /// a hardware backend: signs, attests, does not derive.
    pub(crate) struct SigningOnly {
        pub(crate) keys: Vec<SigningKey>,
        pub(crate) policy: AccessPolicy,
        pub(crate) custody: KeyCustody,
    }

    impl SigningOnly {
        pub(crate) fn new(custody: KeyCustody) -> Self {
            Self {
                keys: RootKeyClass::ALL
                    .iter()
                    .map(|_| SigningKey::generate(SignatureAlgorithm::Es256).unwrap())
                    .collect(),
                policy: policy(),
                custody,
            }
        }

        fn key(&self, class: RootKeyClass) -> &SigningKey {
            let index = RootKeyClass::ALL.iter().position(|c| *c == class).unwrap();
            &self.keys[index]
        }
    }

    impl KeyManager for SigningOnly {
        fn custody(&self) -> KeyCustody {
            self.custody
        }

        fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
            Ok(self.key(class).public_key())
        }

        fn sign_with_root(
            &self,
            class: RootKeyClass,
            caller: &SpiffeId,
            message: &[u8],
        ) -> Result<Vec<u8>, KeyManagerError> {
            if !self.policy.permits_root(class, caller) {
                return Err(KeyManagerError::AccessDenied);
            }
            self.key(class)
                .sign(message)
                .map_err(|_| KeyManagerError::Failed)
        }
    }

    const T: UnixMillis = UnixMillis(1_800_000_000_000);

    #[test]
    fn names_are_stable_and_match_the_serde_form() {
        let roots = [
            "issuer",
            "revocation",
            "freshness",
            "enrolment",
            "ledger_checkpoint",
            "agent_card",
        ];
        for (class, name) in RootKeyClass::ALL.into_iter().zip(roots) {
            assert_eq!(class.as_str(), name);
            assert_eq!(class.to_string(), name);
            assert_eq!(serde_json::to_value(class).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<RootKeyClass>(name.into()).unwrap(),
                class
            );
        }
        let masters = [
            "argument_hash",
            "session_seal",
            "approval_code",
            "subject_map",
        ];
        for (master, name) in DerivationMaster::ALL.into_iter().zip(masters) {
            assert_eq!(master.as_str(), name);
            assert_eq!(master.to_string(), name);
            assert_eq!(serde_json::to_value(master).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<DerivationMaster>(name.into()).unwrap(),
                master
            );
        }
    }

    #[test]
    fn unknown_names_are_refused() {
        for name in ["Issuer", "ISSUER", "root", "", "argument_hash"] {
            assert!(serde_json::from_value::<RootKeyClass>(name.into()).is_err());
        }
        for name in ["ArgumentHash", "argument-hash", "", "issuer"] {
            assert!(serde_json::from_value::<DerivationMaster>(name.into()).is_err());
        }
    }

    #[test]
    fn each_key_is_usable_by_exactly_its_own_workload() {
        let policy = policy();
        let everyone: Vec<SpiffeId> = RootKeyClass::ALL
            .iter()
            .map(|class| policy.root_user(*class).clone())
            .chain(
                DerivationMaster::ALL
                    .iter()
                    .map(|master| policy.master_user(*master).clone()),
            )
            .collect();
        assert_eq!(everyone.len(), 10);
        for class in RootKeyClass::ALL {
            let allowed: Vec<&SpiffeId> = everyone
                .iter()
                .filter(|caller| policy.permits_root(class, caller))
                .collect();
            assert_eq!(allowed, vec![policy.root_user(class)], "{class}");
        }
        for master in DerivationMaster::ALL {
            let allowed: Vec<&SpiffeId> = everyone
                .iter()
                .filter(|caller| policy.permits_master(master, caller))
                .collect();
            assert_eq!(allowed, vec![policy.master_user(master)], "{master}");
        }
        assert!(!policy.permits_root(RootKeyClass::Issuer, &spiffe("stranger")));
    }

    #[test]
    fn the_policy_round_trips_and_must_be_complete() {
        let policy = policy();
        let json = serde_json::to_value(&policy).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 10);
        assert_eq!(
            serde_json::from_value::<AccessPolicy>(json.clone()).unwrap(),
            policy
        );

        let mut missing = json.clone();
        missing.as_object_mut().unwrap().remove("subject_map");
        assert!(serde_json::from_value::<AccessPolicy>(missing).is_err());

        let mut extra = json.clone();
        extra
            .as_object_mut()
            .unwrap()
            .insert("anyone".into(), "spiffe://eval.example/ns/a/sa/b".into());
        assert!(serde_json::from_value::<AccessPolicy>(extra).is_err());

        let mut wildcard = json;
        wildcard["issuer"] = "*".into();
        assert!(serde_json::from_value::<AccessPolicy>(wildcard).is_err());
    }

    // ---- Handles --------------------------------------------------------

    #[test]
    fn a_handle_signs_as_the_workload_it_was_bound_to_and_no_other() {
        let manager: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(KeyCustody::Hardware));
        let issuer = KeyHandle::bind(manager.clone(), spiffe("issuer"));
        assert_eq!(issuer.caller(), &spiffe("issuer"));
        let signature = issuer.sign_with_root(RootKeyClass::Issuer, b"m").unwrap();
        issuer
            .root_public_key(RootKeyClass::Issuer)
            .unwrap()
            .verify(b"m", &signature)
            .unwrap();
        // The handle carries its identity into every call: the issuer's
        // handle cannot sign with the revocation root, and a handle for a
        // stranger signs with nothing.
        assert_eq!(
            issuer.sign_with_root(RootKeyClass::Revocation, b"m"),
            Err(KeyManagerError::AccessDenied)
        );
        let stranger = KeyHandle::bind(manager, spiffe("stranger"));
        for class in RootKeyClass::ALL {
            assert_eq!(
                stranger.sign_with_root(class, b"m"),
                Err(KeyManagerError::AccessDenied),
                "{class}"
            );
        }
    }

    #[test]
    fn a_handle_gives_a_root_signer_for_its_workload() {
        let manager: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(KeyCustody::Hardware));
        let ledger = KeyHandle::bind(manager, spiffe("ledger"));
        let signer = ledger.root_signer(RootKeyClass::LedgerCheckpoint).unwrap();
        assert_eq!(signer.class(), RootKeyClass::LedgerCheckpoint);
        assert_eq!(signer.algorithm(), SignatureAlgorithm::Es256);
        let signature = signer.sign(b"checkpoint").unwrap();
        signer
            .public_key()
            .verify(b"checkpoint", &signature)
            .unwrap();
        assert_eq!(
            ledger.root_signer(RootKeyClass::Issuer).unwrap().sign(b"x"),
            Err(SignError::Denied)
        );
    }

    #[test]
    fn a_handle_is_clone_send_sync_and_prints_no_key_material() {
        fn assert_send_sync<T: Send + Sync + Clone>(_: &T) {}
        let manager: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(KeyCustody::Evaluation));
        let handle = KeyHandle::bind(manager, spiffe("issuer"));
        assert_send_sync(&handle);
        let text = format!("{handle:?}");
        assert!(text.contains("sa/issuer"));
        assert!(text.contains("evaluation"));
        assert!(!text.contains("keys"));
        assert_eq!(handle.clone().caller(), handle.caller());
    }

    // ---- Derivation as a capability ------------------------------------

    #[test]
    fn a_key_manager_without_derivation_refuses_to_derive() {
        let manager: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(KeyCustody::Hardware));
        let handle = KeyHandle::bind(manager.clone(), spiffe("gateway-hash"));
        assert_eq!(
            handle.derive(DerivationMaster::ArgumentHash, &[b"info"]),
            Err(KeyManagerError::NoDerivation)
        );
        assert_eq!(
            manager.derive(
                DerivationMaster::ArgumentHash,
                &spiffe("gateway-hash"),
                &[b"info"]
            ),
            Err(KeyManagerError::NoDerivation)
        );
        assert_eq!(
            KeyManagerError::NoDerivation.to_string(),
            "the key manager does not derive keys"
        );
    }

    // ---- Custody attestation -------------------------------------------

    #[test]
    fn an_attestation_verifies_under_the_pinned_root_and_names_the_custody() {
        for custody in [KeyCustody::Hardware, KeyCustody::Evaluation] {
            let manager: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(custody));
            let enrolment = KeyHandle::bind(manager.clone(), spiffe("enrolment"));
            let root = manager.root_public_key(RootKeyClass::Enrolment).unwrap();
            let attestation = enrolment
                .attest_custody(RootKeyClass::Enrolment, T)
                .unwrap();
            assert_eq!(attestation.custody, custody);
            assert_eq!(attestation.key_id, root.key_id());
            assert_eq!(attestation.attester, root.key_id());
            assert_eq!(attestation.signature.len(), 64);
            let verified = attestation
                .verify(&root, UnixMillis(T.as_millis() - 1))
                .unwrap();
            assert_eq!(verified.custody(), custody);
            assert_eq!(verified.key_id(), &root.key_id());
            assert_eq!(verified.not_after(), Some(T));
            assert_eq!(
                verified.permits_high_impact(),
                custody.permits_high_impact()
            );
        }
    }

    #[test]
    fn attestation_is_access_controlled_like_any_signature() {
        let manager: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(KeyCustody::Hardware));
        let issuer = KeyHandle::bind(manager, spiffe("issuer"));
        assert_eq!(
            issuer.attest_custody(RootKeyClass::Enrolment, T),
            Err(KeyManagerError::AccessDenied)
        );
        assert!(issuer.attest_custody(RootKeyClass::Issuer, T).is_ok());
    }

    #[test]
    fn a_forged_hardware_claim_is_refused() {
        let manager: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(KeyCustody::Evaluation));
        let enrolment = KeyHandle::bind(manager.clone(), spiffe("enrolment"));
        let root = manager.root_public_key(RootKeyClass::Enrolment).unwrap();
        let honest = enrolment
            .attest_custody(RootKeyClass::Enrolment, T)
            .unwrap();
        assert_eq!(honest.custody, KeyCustody::Evaluation);

        // Flipping the custody class under the same signature.
        let mut forged = honest.clone();
        forged.custody = KeyCustody::Hardware;
        assert_eq!(
            forged.verify(&root, UnixMillis(0)),
            Err(CustodyError::BadSignature)
        );

        // Re-targeting the attestation at another key.
        let mut other_key = honest.clone();
        other_key.key_id = manager
            .root_public_key(RootKeyClass::Issuer)
            .unwrap()
            .key_id();
        assert_eq!(
            other_key.verify(&root, UnixMillis(0)),
            Err(CustodyError::BadSignature)
        );

        // Extending the expiry.
        let mut extended = honest.clone();
        extended.not_after = UnixMillis(T.as_millis() + 1);
        assert_eq!(
            extended.verify(&root, UnixMillis(0)),
            Err(CustodyError::BadSignature)
        );

        // Signing the hardware claim with a key that is not the pinned root:
        // the attester name is the forger's, so the pinned root does not
        // match; and if the forger also writes the pinned root's name, the
        // signature does not verify.
        let forger: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(KeyCustody::Hardware));
        let forged_elsewhere = KeyHandle::bind(forger, spiffe("enrolment"))
            .attest_custody(RootKeyClass::Enrolment, T)
            .unwrap();
        assert_eq!(forged_elsewhere.custody, KeyCustody::Hardware);
        assert_eq!(
            forged_elsewhere.verify(&root, UnixMillis(0)),
            Err(CustodyError::UnknownAttester)
        );
        let mut renamed = forged_elsewhere;
        renamed.attester = root.key_id();
        assert_eq!(
            renamed.verify(&root, UnixMillis(0)),
            Err(CustodyError::BadSignature)
        );
    }

    #[test]
    fn an_expired_attestation_is_refused_after_its_signature_is_checked() {
        let manager: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(KeyCustody::Hardware));
        let root = manager.root_public_key(RootKeyClass::Enrolment).unwrap();
        let attestation = KeyHandle::bind(manager, spiffe("enrolment"))
            .attest_custody(RootKeyClass::Enrolment, T)
            .unwrap();
        assert_eq!(attestation.verify(&root, T), Err(CustodyError::Expired));
        assert_eq!(
            attestation.verify(&root, UnixMillis(T.as_millis() + 1)),
            Err(CustodyError::Expired)
        );
        assert!(
            attestation
                .verify(&root, UnixMillis(T.as_millis() - 1))
                .is_ok()
        );
        // A forgery that is also expired is reported as a forgery.
        let mut forged = attestation;
        forged.custody = KeyCustody::Evaluation;
        assert_eq!(
            forged.verify(&root, UnixMillis(T.as_millis() + 1)),
            Err(CustodyError::BadSignature)
        );
    }

    #[test]
    fn an_attestation_is_refused_under_a_key_that_is_not_an_es256_root() {
        let manager: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(KeyCustody::Hardware));
        let attestation = KeyHandle::bind(manager, spiffe("enrolment"))
            .attest_custody(RootKeyClass::Enrolment, T)
            .unwrap();
        let ed25519 = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let mut renamed = attestation;
        renamed.attester = ed25519.key_id();
        assert_eq!(
            renamed.verify(&ed25519.public_key(), UnixMillis(0)),
            Err(CustodyError::NotEs256)
        );
    }

    #[test]
    fn the_signed_message_frames_every_field_under_a_label() {
        let key_id = KeyId::parse("k1").unwrap();
        let message = CustodyAttestation::signed_message(KeyCustody::Hardware, &key_id, T);
        let expected = frame_fields(&[
            b"tatarusgate/v1/custody-attestation",
            b"hardware",
            b"k1",
            &T.as_millis().to_be_bytes(),
        ]);
        assert_eq!(message, expected);
        assert_ne!(
            message,
            CustodyAttestation::signed_message(KeyCustody::Evaluation, &key_id, T)
        );
        assert_ne!(
            message,
            CustodyAttestation::signed_message(
                KeyCustody::Hardware,
                &KeyId::parse("k2").unwrap(),
                T
            )
        );
    }

    #[test]
    fn an_attestation_round_trips_through_json_with_a_base64url_signature() {
        let manager: Arc<dyn KeyManager> = Arc::new(SigningOnly::new(KeyCustody::Hardware));
        let attestation = KeyHandle::bind(manager, spiffe("enrolment"))
            .attest_custody(RootKeyClass::Enrolment, T)
            .unwrap();
        let json = serde_json::to_value(&attestation).unwrap();
        assert_eq!(json["custody"], "hardware");
        assert_eq!(json.as_object().unwrap().len(), 5);
        let signature = json["signature"].as_str().unwrap().to_owned();
        assert!(!signature.contains('=') && !signature.contains('+'));
        let back: CustodyAttestation = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back, attestation);
        let mut extra = json.clone();
        extra["extra"] = true.into();
        assert!(serde_json::from_value::<CustodyAttestation>(extra).is_err());
        let mut padded = json;
        padded["signature"] = format!("{signature}=").into();
        assert!(serde_json::from_value::<CustodyAttestation>(padded).is_err());
    }

    #[test]
    fn custody_without_an_attestation_is_evaluation() {
        let key_id = KeyId::parse("k1").unwrap();
        let unattested = VerifiedCustody::unattested(key_id.clone());
        assert_eq!(unattested.custody(), KeyCustody::Evaluation);
        assert!(!unattested.permits_high_impact());
        assert_eq!(unattested.not_after(), None);
        let chain = VerifiedCustody::of_verified_chain(KeyCustody::Hardware, key_id);
        assert!(chain.permits_high_impact());
        assert_eq!(chain.not_after(), None);
    }
}
