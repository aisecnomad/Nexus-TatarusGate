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
//! Every operation names the workload that is asking, and the key manager
//! checks it against an [`AccessPolicy`] in which each key is usable by
//! exactly one workload identity. A caller's identity is the SPIFFE ID the
//! enforcement point verified on the connection; code that passes any other
//! value here defeats the check.

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::{KeyCustody, KeyId, Namespace, SpiffeId, UserHandle};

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

/// The holder of a deployment's root keys and derivation masters.
///
/// Implementations must keep these promises:
///
/// * No operation returns or logs a root private key or a master.
/// * `sign_with_root` and `derive` refuse, with
///   [`KeyManagerError::AccessDenied`], any caller that is not the one
///   workload assigned to the key, and do so before touching the key.
/// * Root keys are ES256. `sign_with_root` returns the 64-byte `r || s`
///   signature.
/// * `derive` is a deterministic function of the master and `info`, so every
///   replica that asks with the same `info` gets the same key. Different
///   `info` lists give unrelated keys: `info` is a list of fields, and an
///   implementation must bind the boundaries between them (as
///   [`frame_fields`](crate::frame_fields) does), so `["ab", "c"]` and
///   `["a", "bc"]` are different derivations.
/// * When the key manager cannot answer, the operation fails. Nothing falls
///   back to a local or default key.
pub trait KeyManager: Send + Sync {
    /// Where the keys live. A verifier learns this from signed data and
    /// refuses high-impact work under [`KeyCustody::Evaluation`].
    fn custody(&self) -> KeyCustody;

    /// The public key of the root key of `class`. Public keys are not
    /// access-controlled.
    ///
    /// # Errors
    /// Returns [`KeyManagerError`] when the key manager cannot answer.
    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError>;

    /// Signs `message` with the root key of `class` on behalf of `caller`.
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

    /// Derives a 32-byte key from `master` on behalf of `caller`.
    ///
    /// `info` says what the key is for: typically the node or pool, the
    /// tenant and the rotation epoch. The caller chooses the epoch; this
    /// crate reads no clock.
    ///
    /// # Errors
    /// Returns [`KeyManagerError::AccessDenied`] when `caller` is not the
    /// workload assigned to the master, and the other variants when the key
    /// manager cannot derive.
    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError>;
}

/// Map a validated provider subject to the tenant's opaque user handle.
/// Both minting and revocation must use exactly this field order and the
/// existing eight-byte prefix. The caller is the authenticated Token Service
/// workload, never a SPIFFE ID supplied by an event or a request header.
///
/// # Errors
/// Refuses empty identifiers and propagates the key manager's access and
/// availability checks. No fallback handle is produced.
pub fn derive_user_handle(
    manager: &dyn KeyManager,
    caller: &SpiffeId,
    tenant: &Namespace,
    issuer: &str,
    subject: &str,
) -> Result<UserHandle, KeyManagerError> {
    if issuer.is_empty() || subject.is_empty() {
        return Err(KeyManagerError::Failed);
    }
    let derived = manager.derive(
        DerivationMaster::SubjectMap,
        caller,
        &[
            tenant.as_str().as_bytes(),
            issuer.as_bytes(),
            subject.as_bytes(),
        ],
    )?;
    let mut prefix = [0u8; 8];
    for (dst, src) in prefix.iter_mut().zip(derived.expose_secret()) {
        *dst = *src;
    }
    Ok(UserHandle::from_bytes(prefix))
}

/// A root key of a key manager, used on behalf of one caller, as a
/// [`Signer`].
///
/// This lets [`dsse::sign`](crate::dsse::sign) and
/// [`jws::sign_compact`](crate::jws::sign_compact) sign with a key that never
/// leaves the key manager. Building one does not grant anything: every
/// signature is still checked against the access policy by the key manager.
pub struct RootSigner<'a> {
    manager: &'a dyn KeyManager,
    class: RootKeyClass,
    caller: &'a SpiffeId,
    public: PublicKey,
}

impl<'a> RootSigner<'a> {
    /// Binds the root key of `class` and the calling workload.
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
                KeyManagerError::Failed => SignError::Failed,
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
}
