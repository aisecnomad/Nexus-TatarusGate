//! Open a token and implement [`KeyManager`].

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::{AuthPin, Ulong};
use tatarus_core::{KeyCustody, SpiffeId};
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
    frame_fields, normalize_s_low_p256, sha256,
};
use zeroize::{Zeroize, Zeroizing};

use crate::pin::read_pin_file;
use crate::point::public_key_from_ec_point;

/// P-256 named-curve OID, DER encoded.
const P256_EC_PARAMS: [u8; 10] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// How to reach one token.
#[derive(Clone)]
pub struct Pkcs11Config {
    /// Absolute path of the vendor PKCS#11 module.
    pub module: PathBuf,
    /// Token label to open.
    pub token_label: String,
    /// File that holds the user PIN.
    pub pin_file: PathBuf,
    /// Which workload may use which key.
    pub access: AccessPolicy,
}

impl fmt::Debug for Pkcs11Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11Config")
            .field("module", &self.module)
            .field("token_label", &self.token_label)
            .field("pin_file", &self.pin_file)
            .finish_non_exhaustive()
    }
}

/// Why a PKCS#11 manager could not be opened or provisioned.
#[derive(Debug, thiserror::Error)]
pub enum Pkcs11Error {
    /// The module path is missing or not an absolute regular file.
    #[error("the PKCS#11 module path is missing or not an absolute regular file")]
    Module,
    /// The PIN file was refused.
    #[error(transparent)]
    Pin(#[from] crate::pin::PinError),
    /// No token with the configured label is present.
    #[error("no token with the configured label is present")]
    TokenMissing,
    /// More than one token has the configured label.
    #[error("more than one token has the configured label")]
    TokenAmbiguous,
    /// Login or a later token operation failed.
    #[error("the PKCS#11 token refused the operation")]
    Token,
    /// A required key is missing.
    #[error("the token is missing a required TatarusGate key")]
    KeyMissing,
    /// A key on the token could have existed outside it: it is extractable
    /// or was ever extractable, is or was ever not sensitive, was not
    /// generated on the token, or can be used without logging in.
    #[error(
        "a TatarusGate key on the token is extractable, not sensitive, not generated on the token, or not private"
    )]
    ExtractableKey,
    /// Two objects share a TatarusGate label.
    #[error("the token has two objects with the same TatarusGate label")]
    DuplicateKey,
}

/// A [`KeyManager`] whose keys live on a PKCS#11 token.
pub struct Pkcs11KeyManager {
    access: AccessPolicy,
    custody: KeyCustody,
    // Keep the module loaded for the life of the session.
    _pkcs11: Pkcs11,
    session: Mutex<Session>,
    roots: RootHandles,
    masters: MasterHandles,
}

struct RootHandles {
    issuer: ObjectHandle,
    revocation: ObjectHandle,
    freshness: ObjectHandle,
    enrolment: ObjectHandle,
    ledger_checkpoint: ObjectHandle,
    agent_card: ObjectHandle,
}

struct MasterHandles {
    argument_hash: ObjectHandle,
    session_seal: ObjectHandle,
    approval_code: ObjectHandle,
    subject_map: ObjectHandle,
}

impl RootHandles {
    fn private(&self, class: RootKeyClass) -> ObjectHandle {
        match class {
            RootKeyClass::Issuer => self.issuer,
            RootKeyClass::Revocation => self.revocation,
            RootKeyClass::Freshness => self.freshness,
            RootKeyClass::Enrolment => self.enrolment,
            RootKeyClass::LedgerCheckpoint => self.ledger_checkpoint,
            RootKeyClass::AgentCard => self.agent_card,
        }
    }
}

impl MasterHandles {
    fn get(&self, master: DerivationMaster) -> ObjectHandle {
        match master {
            DerivationMaster::ArgumentHash => self.argument_hash,
            DerivationMaster::SessionSeal => self.session_seal,
            DerivationMaster::ApprovalCode => self.approval_code,
            DerivationMaster::SubjectMap => self.subject_map,
        }
    }
}

impl Pkcs11KeyManager {
    /// Opens the token named by `config` and loads the ten TatarusGate keys.
    ///
    /// # Errors
    /// Returns [`Pkcs11Error`] when the module, PIN, token or keys cannot be
    /// used. A missing key is not created here; call [`Self::provision`] first.
    pub fn open(config: &Pkcs11Config) -> Result<Self, Pkcs11Error> {
        let pin = read_pin_file(&config.pin_file)?;
        let (pkcs11, session, custody) = open_session(config, &pin)?;
        let roots = RootHandles {
            issuer: find_private(&session, root_label(RootKeyClass::Issuer))?,
            revocation: find_private(&session, root_label(RootKeyClass::Revocation))?,
            freshness: find_private(&session, root_label(RootKeyClass::Freshness))?,
            enrolment: find_private(&session, root_label(RootKeyClass::Enrolment))?,
            ledger_checkpoint: find_private(&session, root_label(RootKeyClass::LedgerCheckpoint))?,
            agent_card: find_private(&session, root_label(RootKeyClass::AgentCard))?,
        };
        let masters = MasterHandles {
            argument_hash: find_secret(&session, master_label(DerivationMaster::ArgumentHash))?,
            session_seal: find_secret(&session, master_label(DerivationMaster::SessionSeal))?,
            approval_code: find_secret(&session, master_label(DerivationMaster::ApprovalCode))?,
            subject_map: find_secret(&session, master_label(DerivationMaster::SubjectMap))?,
        };
        for class in RootKeyClass::ALL {
            refuse_extractable(&session, roots.private(class))?;
            let _ = public_key(&session, class)?;
        }
        for master in DerivationMaster::ALL {
            refuse_extractable(&session, masters.get(master))?;
        }
        Ok(Self {
            access: config.access.clone(),
            custody,
            _pkcs11: pkcs11,
            session: Mutex::new(session),
            roots,
            masters,
        })
    }

    /// Creates any missing TatarusGate keys on the token.
    ///
    /// Existing keys are left untouched. A key that is already present and
    /// extractable is refused rather than replaced.
    ///
    /// # Errors
    /// Returns [`Pkcs11Error`] when the token cannot be opened or a key
    /// cannot be created.
    pub fn provision(config: &Pkcs11Config) -> Result<(), Pkcs11Error> {
        let pin = read_pin_file(&config.pin_file)?;
        let (_pkcs11, session, _) = open_session(config, &pin)?;
        for class in RootKeyClass::ALL {
            match find_optional(&session, root_label(class), ObjectClass::PRIVATE_KEY)? {
                Some(handle) => refuse_extractable(&session, handle)?,
                None => generate_root(&session, class)?,
            }
        }
        for master in DerivationMaster::ALL {
            match find_optional(&session, master_label(master), ObjectClass::SECRET_KEY)? {
                Some(handle) => refuse_extractable(&session, handle)?,
                None => generate_master(&session, master)?,
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Pkcs11KeyManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11KeyManager")
            .field("custody", &self.custody)
            .finish_non_exhaustive()
    }
}

impl KeyManager for Pkcs11KeyManager {
    fn custody(&self) -> KeyCustody {
        self.custody
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        let session = self.session.lock().map_err(|_| KeyManagerError::Failed)?;
        public_key(&session, class).map_err(|_| KeyManagerError::Failed)
    }

    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        if !self.access.permits_root(class, caller) {
            return Err(KeyManagerError::AccessDenied);
        }
        let session = self.session.lock().map_err(|_| KeyManagerError::Failed)?;
        let digest = sha256(message);
        let mut signature = session
            .sign(
                &Mechanism::Ecdsa,
                self.roots.private(class),
                digest.as_bytes(),
            )
            .map_err(|_| KeyManagerError::Unavailable)?;
        let array = <&mut [u8; 64]>::try_from(signature.as_mut_slice())
            .map_err(|_| KeyManagerError::Failed)?;
        normalize_s_low_p256(array);
        let public = public_key(&session, class).map_err(|_| KeyManagerError::Failed)?;
        public
            .verify_low_s(message, &signature)
            .map_err(|_| KeyManagerError::Failed)?;
        Ok(signature)
    }

    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        if !self.access.permits_master(master, caller) {
            return Err(KeyManagerError::AccessDenied);
        }
        let session = self.session.lock().map_err(|_| KeyManagerError::Failed)?;
        // SoftHSM has no CKM_HKDF. The master never leaves the token, so
        // derivation is HMAC-SHA-256 over the per-master label and the
        // length-framed info. Distinct field lists stay distinct.
        let mut data = Vec::from(derivation_label(master));
        data.extend_from_slice(&frame_fields(info));
        let mut mac = session
            .sign(&Mechanism::Sha256Hmac, self.masters.get(master), &data)
            .map_err(|_| KeyManagerError::Unavailable)?;
        let converted = <[u8; 32]>::try_from(mac.as_slice());
        mac.zeroize();
        let mut bytes = converted.map_err(|_| KeyManagerError::Failed)?;
        let secret = Secret::from_slice(&bytes).ok_or(KeyManagerError::Failed);
        bytes.zeroize();
        secret
    }
}

fn open_session(
    config: &Pkcs11Config,
    pin: &Zeroizing<Vec<u8>>,
) -> Result<(Pkcs11, Session, KeyCustody), Pkcs11Error> {
    let module = check_module(&config.module)?;
    let pkcs11 = Pkcs11::new(&module).map_err(|_| Pkcs11Error::Token)?;
    match pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) => {}
        Err(cryptoki::error::Error::Pkcs11(
            cryptoki::error::RvError::CryptokiAlreadyInitialized,
            _,
        )) => {}
        Err(_) => return Err(Pkcs11Error::Token),
    }
    let mut matched = None;
    for slot in pkcs11
        .get_slots_with_initialized_token()
        .map_err(|_| Pkcs11Error::Token)?
    {
        let info = pkcs11
            .get_token_info(slot)
            .map_err(|_| Pkcs11Error::Token)?;
        if info.label().trim() == config.token_label {
            if matched.is_some() {
                return Err(Pkcs11Error::TokenAmbiguous);
            }
            matched = Some(slot);
        }
    }
    let slot = matched.ok_or(Pkcs11Error::TokenMissing)?;
    let hardware = pkcs11
        .get_slot_info(slot)
        .map_err(|_| Pkcs11Error::Token)?
        .hardware_slot();
    let custody = if hardware {
        KeyCustody::Hardware
    } else {
        KeyCustody::Evaluation
    };
    let session = pkcs11
        .open_rw_session(slot)
        .map_err(|_| Pkcs11Error::Token)?;
    let pin_text = std::str::from_utf8(pin).map_err(|_| Pkcs11Error::Token)?;
    match session.login(
        UserType::User,
        Some(&AuthPin::new(pin_text.to_owned().into_boxed_str())),
    ) {
        Ok(()) => {}
        // Login state is per application. A second manager in this process
        // finds the user already logged in, and that is the state it needs.
        Err(cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::UserAlreadyLoggedIn, _)) => {}
        Err(_) => return Err(Pkcs11Error::Token),
    }
    Ok((pkcs11, session, custody))
}

fn check_module(path: &Path) -> Result<PathBuf, Pkcs11Error> {
    if !path.is_absolute() {
        return Err(Pkcs11Error::Module);
    }
    // Distro packages install the module as a symlink. Resolve it once, check
    // the target, and load that target. Loading the unresolved path would
    // follow a symlink replaced after the check.
    let resolved = std::fs::canonicalize(path).map_err(|_| Pkcs11Error::Module)?;
    let meta = std::fs::metadata(&resolved).map_err(|_| Pkcs11Error::Module)?;
    if !meta.is_file() {
        return Err(Pkcs11Error::Module);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // A module, or a directory that can replace it, writable by group or
        // others is a code-execution path into the signer. The owner must be
        // root or this process: an unprivileged account must not supply the
        // code that holds the keys.
        if meta.mode() & 0o022 != 0 || !owned_by_root_or_self(meta.uid()) {
            return Err(Pkcs11Error::Module);
        }
        let parent = resolved.parent().ok_or(Pkcs11Error::Module)?;
        let parent_meta = std::fs::metadata(parent).map_err(|_| Pkcs11Error::Module)?;
        if !parent_meta.is_dir()
            || parent_meta.mode() & 0o022 != 0
            || !owned_by_root_or_self(parent_meta.uid())
        {
            return Err(Pkcs11Error::Module);
        }
    }
    Ok(resolved)
}

#[cfg(unix)]
pub(crate) fn owned_by_root_or_self(uid: u32) -> bool {
    uid == 0 || uid == rustix::process::geteuid().as_raw()
}

fn root_label(class: RootKeyClass) -> String {
    format!("tatarus.root.{}", class.as_str())
}

fn master_label(master: DerivationMaster) -> String {
    format!("tatarus.master.{}", master.as_str())
}

fn derivation_label(master: DerivationMaster) -> &'static [u8] {
    match master {
        DerivationMaster::ArgumentHash => b"tatarusgate/v1/pkcs11/derive/argument_hash",
        DerivationMaster::SessionSeal => b"tatarusgate/v1/pkcs11/derive/session_seal",
        DerivationMaster::ApprovalCode => b"tatarusgate/v1/pkcs11/derive/approval_code",
        DerivationMaster::SubjectMap => b"tatarusgate/v1/pkcs11/derive/subject_map",
    }
}

fn find_private(session: &Session, label: String) -> Result<ObjectHandle, Pkcs11Error> {
    find_optional(session, label, ObjectClass::PRIVATE_KEY)?.ok_or(Pkcs11Error::KeyMissing)
}

fn find_secret(session: &Session, label: String) -> Result<ObjectHandle, Pkcs11Error> {
    find_optional(session, label, ObjectClass::SECRET_KEY)?.ok_or(Pkcs11Error::KeyMissing)
}

fn find_optional(
    session: &Session,
    label: String,
    class: ObjectClass,
) -> Result<Option<ObjectHandle>, Pkcs11Error> {
    let found = session
        .find_objects(&[
            Attribute::Class(class),
            Attribute::Label(label.into_bytes()),
        ])
        .map_err(|_| Pkcs11Error::Token)?;
    match found.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(*one)),
        _ => Err(Pkcs11Error::DuplicateKey),
    }
}

fn public_key(session: &Session, class: RootKeyClass) -> Result<PublicKey, Pkcs11Error> {
    let handle = find_optional(session, root_label(class), ObjectClass::PUBLIC_KEY)?
        .ok_or(Pkcs11Error::KeyMissing)?;
    let attrs = session
        .get_attributes(handle, &[cryptoki::object::AttributeType::EcPoint])
        .map_err(|_| Pkcs11Error::Token)?;
    let mut point = None;
    for attr in attrs {
        if let Attribute::EcPoint(bytes) = attr {
            point = Some(bytes);
        }
    }
    let point = point.ok_or(Pkcs11Error::Token)?;
    public_key_from_ec_point(&point).map_err(|_| Pkcs11Error::Token)
}

/// Refuses a key unless the token vouches that it never existed outside the
/// token and cannot be used without the PIN.
///
/// `CKA_EXTRACTABLE` and `CKA_SENSITIVE` describe the key now; a key imported
/// from software, or created extractable and later switched off, passes them.
/// So the token must also report `CKA_NEVER_EXTRACTABLE` and
/// `CKA_ALWAYS_SENSITIVE` (the key was never exportable in plaintext),
/// `CKA_LOCAL` (it was generated on the token, not imported) and
/// `CKA_PRIVATE` (a session that has not logged in cannot use it). Any of the
/// six the token does not report counts as the unsafe value.
#[allow(clippy::wildcard_enum_match_arm)]
fn refuse_extractable(session: &Session, handle: ObjectHandle) -> Result<(), Pkcs11Error> {
    use cryptoki::object::AttributeType;
    let attrs = session
        .get_attributes(
            handle,
            &[
                AttributeType::Extractable,
                AttributeType::Sensitive,
                AttributeType::NeverExtractable,
                AttributeType::AlwaysSensitive,
                AttributeType::Local,
                AttributeType::Private,
            ],
        )
        .map_err(|_| Pkcs11Error::Token)?;
    let mut extractable = true;
    let mut sensitive = false;
    let mut never_extractable = false;
    let mut always_sensitive = false;
    let mut local = false;
    let mut private = false;
    for attr in attrs {
        match attr {
            Attribute::Extractable(value) => extractable = value,
            Attribute::Sensitive(value) => sensitive = value,
            Attribute::NeverExtractable(value) => never_extractable = value,
            Attribute::AlwaysSensitive(value) => always_sensitive = value,
            Attribute::Local(value) => local = value,
            Attribute::Private(value) => private = value,
            // cryptoki marks Attribute non-exhaustive, so a future variant
            // cannot be named here. The attributes this check asked for are
            // handled above; anything else is ignored.
            #[allow(clippy::wildcard_enum_match_arm)]
            _ => {}
        }
    }
    if !extractable && sensitive && never_extractable && always_sensitive && local && private {
        Ok(())
    } else {
        Err(Pkcs11Error::ExtractableKey)
    }
}

fn generate_root(session: &Session, class: RootKeyClass) -> Result<(), Pkcs11Error> {
    let label = root_label(class).into_bytes();
    let public = [
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(KeyType::EC),
        Attribute::Token(true),
        Attribute::Verify(true),
        Attribute::Label(label.clone()),
        Attribute::EcParams(P256_EC_PARAMS.to_vec()),
    ];
    let private = [
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::KeyType(KeyType::EC),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Sign(true),
        Attribute::Label(label),
    ];
    session
        .generate_key_pair(&Mechanism::EccKeyPairGen, &public, &private)
        .map_err(|_| Pkcs11Error::Token)?;
    Ok(())
}

fn generate_master(session: &Session, master: DerivationMaster) -> Result<(), Pkcs11Error> {
    let template = [
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::KeyType(KeyType::GENERIC_SECRET),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Sign(true),
        Attribute::ValueLen(Ulong::new(32)),
        Attribute::Label(master_label(master).into_bytes()),
    ];
    session
        .generate_key(&Mechanism::GenericSecretKeyGen, &template)
        .map_err(|_| Pkcs11Error::Token)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::{Pkcs11Error, check_module};

    fn set_mode(path: &std::path::Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A directory and a module in it that `check_module` accepts.
    fn good() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o755);
        let module = dir.path().join("module.so");
        std::fs::write(&module, b"not a real module").unwrap();
        set_mode(&module, 0o755);
        (dir, module)
    }

    #[test]
    fn a_closed_module_in_a_closed_directory_is_accepted_as_its_resolved_path() {
        let (dir, module) = good();
        let resolved = std::fs::canonicalize(&module).unwrap();
        assert_eq!(check_module(&module).unwrap(), resolved);

        // A link is followed once, and the target is what is returned, so
        // that the loader gets the file that was checked.
        let link = dir.path().join("link.so");
        symlink(&module, &link).unwrap();
        assert_eq!(check_module(&link).unwrap(), resolved);
    }

    #[test]
    fn what_is_not_a_closed_regular_module_is_refused() {
        let (dir, module) = good();
        let refused = |path: &std::path::Path| {
            assert!(
                matches!(check_module(path), Err(Pkcs11Error::Module)),
                "{path:?}"
            );
        };
        refused(std::path::Path::new("relative/module.so"));
        refused(&dir.path().join("missing.so"));
        refused(dir.path());

        for mode in [0o775, 0o757, 0o777, 0o722] {
            set_mode(&module, mode);
            refused(&module);
        }
        set_mode(&module, 0o755);
        assert!(check_module(&module).is_ok());

        // A module that nobody can write is no help if another account can
        // put a different file in its place.
        for mode in [0o775, 0o757, 0o777] {
            set_mode(dir.path(), mode);
            refused(&module);
        }
        set_mode(dir.path(), 0o755);
        assert!(check_module(&module).is_ok());

        // A link whose target is writable is judged by the target.
        let link = dir.path().join("link.so");
        symlink(&module, &link).unwrap();
        set_mode(&module, 0o757);
        refused(&link);
    }

    /// Run as root, which can give the file away; as an ordinary account the
    /// refusal of a foreign owner cannot be set up and this checks nothing.
    #[test]
    fn a_module_owned_by_an_account_that_is_not_trusted_is_refused() {
        let (dir, module) = good();
        let foreign = std::os::unix::fs::chown(&module, Some(61_234), None).is_ok();
        if foreign {
            assert!(matches!(check_module(&module), Err(Pkcs11Error::Module)));
            std::os::unix::fs::chown(&module, Some(0), None).unwrap();
            std::os::unix::fs::chown(dir.path(), Some(61_234), None).unwrap();
            assert!(matches!(check_module(&module), Err(Pkcs11Error::Module)));
        }
    }
}
