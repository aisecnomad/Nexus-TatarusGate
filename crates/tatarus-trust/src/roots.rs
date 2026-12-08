//! The trust roots a node pins at start-up.
//!
//! The file lists the root keys that certify working keys, and the people
//! whose keys may sign statements, with their roles. A node's own
//! configuration pins the SHA-256 digest of the exact bytes of this file, so
//! the file itself needs no signature: whoever can change the digest the node
//! trusts can already change everything the node believes.
//!
//! Key IDs are never read from the file. They are computed from the keys, so
//! a file cannot give one key another key's name.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_canon::{EncodeError, Limits, ParseAsError, canonical_bytes_of, parse_as};
use tatarus_core::{KeyCustody, KeyId, PersonId, Sha256Digest, TrustDomain, UnixMillis};
use tatarus_crypto::{PublicKey, RootKeyClass, constant_time_eq, sha256};

use crate::role::Role;

/// The value of the `schema` member of a trust-roots file.
pub const TRUST_ROOTS_SCHEMA: &str = "tatarusgate/trust-roots/v1";

/// The most root keys a trust-roots file may list. Several roots per class
/// exist so that the next root can be published before it is used, which
/// needs a handful, not a crowd.
pub const MAX_ROOTS: usize = 64;

/// The most signer entries a trust-roots file may list.
pub const MAX_SIGNERS: usize = 1024;

/// The limits the strict parser applies to a trust-roots file. The byte limit
/// is checked before any parsing, so the work a file can cause is bounded by
/// its size. A test loads a file at both entry ceilings with the longest
/// subjects and the largest allowed role sets.
const LIMITS: Limits = Limits::new(1024 * 1024, 8, 100_000);

/// A root key: it certifies working keys of one class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRoot {
    /// The key manager key class this root belongs to.
    pub class: RootKeyClass,
    /// The public key.
    pub key: PublicKey,
    /// The first moment a certificate may be issued under this root.
    pub not_before: UnixMillis,
    /// The first moment a certificate may no longer be issued under this
    /// root.
    pub not_after: UnixMillis,
}

impl TrustRoot {
    /// Whether the root was in force at `at`: `not_before <= at < not_after`.
    #[must_use]
    pub fn is_valid_at(&self, at: UnixMillis) -> bool {
        self.not_before <= at && at < self.not_after
    }
}

/// A person's signing key and the roles it may act in.
///
/// A person may have more than one entry, one per key. Entries are counted by
/// [`subject`](Self::subject), not by key, whenever a number of signers is
/// required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustSigner {
    /// An opaque identifier of the person, such as `person:7f3a9c`. Never an
    /// e-mail address or a name.
    pub subject: PersonId,
    /// The person's public key.
    pub key: PublicKey,
    /// What the key may sign. Never empty in a loaded file.
    pub roles: BTreeSet<Role>,
    /// The first moment the key may no longer sign. A signer has no start
    /// time: a key is added to the file when it is meant to be used.
    pub not_after: UnixMillis,
}

impl TrustSigner {
    /// Whether the key is unexpired at `at`: `at < not_after`.
    #[must_use]
    pub fn is_valid_at(&self, at: UnixMillis) -> bool {
        at < self.not_after
    }

    /// Whether the key may act in `role`.
    #[must_use]
    pub fn has_role(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }
}

/// The trust-roots file as JSON, before any rule has been applied to it.
///
/// Tooling builds one of these and writes it with
/// [`to_canonical_bytes`](Self::to_canonical_bytes). Nothing may trust a
/// document of this type: [`TrustRoots::load`] is the only way to get a
/// usable set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRootsDocument {
    /// Always [`TRUST_ROOTS_SCHEMA`].
    pub schema: String,
    /// The trust domain the roots certify workloads of.
    pub trust_domain: TrustDomain,
    /// The version of this file. A node refuses to move to a lower one: pass
    /// it to [`VersionGuard`](crate::VersionGuard).
    pub version: u64,
    /// Where the root keys live, as the deployment declares it.
    pub custody: KeyCustody,
    /// The root keys.
    pub roots: Vec<TrustRoot>,
    /// The people who sign.
    pub signers: Vec<TrustSigner>,
}

impl TrustRootsDocument {
    /// A document with the schema filled in.
    #[must_use]
    pub fn new(
        trust_domain: TrustDomain,
        version: u64,
        custody: KeyCustody,
        roots: Vec<TrustRoot>,
        signers: Vec<TrustSigner>,
    ) -> Self {
        Self {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            trust_domain,
            version,
            custody,
            roots,
            signers,
        }
    }

    /// The RFC 8785 canonical bytes of the document, which is the form
    /// tooling writes to disk and whose digest a node pins.
    ///
    /// # Errors
    /// Returns [`EncodeError`] when a number in the document cannot be
    /// written exactly, for example a version above 2^53 - 1.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        canonical_bytes_of(self)
    }
}

/// Why a trust-roots file was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TrustRootsError {
    /// The SHA-256 of the file is not the digest the node pins.
    #[error("the trust roots do not match the pinned digest")]
    DigestMismatch,
    /// The file is not strict JSON of the expected shape.
    #[error("the trust roots could not be read: {0}")]
    Parse(#[from] ParseAsError),
    /// The `schema` member is not [`TRUST_ROOTS_SCHEMA`].
    #[error("the trust roots have an unknown schema")]
    Schema,
    /// There is no root key.
    #[error("the trust roots list no root key")]
    NoRoots,
    /// There are more root keys than [`MAX_ROOTS`].
    #[error("the trust roots list more than {MAX_ROOTS} root keys")]
    TooManyRoots,
    /// There are more signers than [`MAX_SIGNERS`].
    #[error("the trust roots list more than {MAX_SIGNERS} signers")]
    TooManySigners,
    /// A root key is never valid: it starts at or after the time it ends.
    #[error("a root key's validity window is empty")]
    EmptyRootWindow,
    /// A signer has no role, so its key could sign nothing.
    #[error("a signer has no role")]
    SignerWithoutRole,
    /// One person is listed as both a key custodian and a platform administrator.
    #[error("a key custodian cannot also be a platform administrator")]
    CustodianIsPlatformAdmin,
    /// Two signers share a key. Each key belongs to one entry, so one key
    /// cannot be counted as two people.
    #[error("two signers share a key")]
    DuplicateSignerKey,
    /// A key appears twice among the roots, or both as a root and as a
    /// signer. A root key certifies one class of working keys, and no key may
    /// be both a root and a person's key.
    #[error("a key is listed more than once among the roots and signers")]
    KeyReused,
}

/// The pinned roots and signers of a deployment.
///
/// A value of this type has passed [`TrustRoots::load`]: the file's bytes
/// matched the digest the node pins, the file was strict JSON of the right
/// shape, and every structural rule held. The fields are private so that no
/// code can build a set that skipped those checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRoots {
    trust_domain: TrustDomain,
    version: u64,
    custody: KeyCustody,
    roots: Vec<TrustRoot>,
    signers: Vec<TrustSigner>,
    digest: Sha256Digest,
    // Key IDs are computed from the keys when the set is built, never read
    // from the file. The maps give the position of the entry.
    root_index: BTreeMap<KeyId, usize>,
    signer_index: BTreeMap<KeyId, usize>,
}

pub(crate) fn canonical_person_id(subject: &PersonId) -> String {
    subject.as_str().to_ascii_lowercase()
}

impl TrustRoots {
    /// Loads the trust roots from the exact bytes of the file.
    ///
    /// The digest is checked first, over the bytes as they are, so a file
    /// that does not match is never parsed. `expected_digest` must come from
    /// the node's own configuration and from nowhere the file's author
    /// controls.
    ///
    /// # Errors
    /// Returns [`TrustRootsError`] for a digest mismatch, a file that is not
    /// strict JSON of the expected shape, or a file that breaks a structural
    /// rule: an empty root set, a root whose window is empty, a signer with
    /// no role, a person with both custody and platform administration roles,
    /// two signers with one key, or a key used twice.
    pub fn load(bytes: &[u8], expected_digest: &Sha256Digest) -> Result<Self, TrustRootsError> {
        let digest = sha256(bytes);
        if !constant_time_eq(digest.as_bytes(), expected_digest.as_bytes()) {
            return Err(TrustRootsError::DigestMismatch);
        }
        let document: TrustRootsDocument = parse_as(bytes, &LIMITS)?;
        Self::from_document(document, digest)
    }

    fn from_document(
        document: TrustRootsDocument,
        digest: Sha256Digest,
    ) -> Result<Self, TrustRootsError> {
        if document.schema != TRUST_ROOTS_SCHEMA {
            return Err(TrustRootsError::Schema);
        }
        if document.roots.is_empty() {
            return Err(TrustRootsError::NoRoots);
        }
        if document.roots.len() > MAX_ROOTS {
            return Err(TrustRootsError::TooManyRoots);
        }
        if document.signers.len() > MAX_SIGNERS {
            return Err(TrustRootsError::TooManySigners);
        }

        let mut root_index = BTreeMap::new();
        let mut seen_keys = BTreeSet::new();
        for (position, root) in document.roots.iter().enumerate() {
            if root.not_before >= root.not_after {
                return Err(TrustRootsError::EmptyRootWindow);
            }
            let key_id = root.key.key_id();
            if !seen_keys.insert(key_id.clone()) {
                return Err(TrustRootsError::KeyReused);
            }
            root_index.insert(key_id, position);
        }

        let mut signer_index = BTreeMap::new();
        let mut custodians = BTreeSet::new();
        let mut administrators = BTreeSet::new();
        for (position, signer) in document.signers.iter().enumerate() {
            if signer.roles.is_empty() {
                return Err(TrustRootsError::SignerWithoutRole);
            }
            let key_id = signer.key.key_id();
            if root_index.contains_key(&key_id) {
                return Err(TrustRootsError::KeyReused);
            }
            if signer_index.insert(key_id, position).is_some() {
                return Err(TrustRootsError::DuplicateSignerKey);
            }
            if signer.has_role(Role::KeyCustodian) {
                custodians.insert(canonical_person_id(&signer.subject));
            }
            if signer.has_role(Role::PlatformAdmin) {
                administrators.insert(canonical_person_id(&signer.subject));
            }
        }
        if !custodians.is_disjoint(&administrators) {
            return Err(TrustRootsError::CustodianIsPlatformAdmin);
        }

        Ok(Self {
            trust_domain: document.trust_domain,
            version: document.version,
            custody: document.custody,
            roots: document.roots,
            signers: document.signers,
            digest,
            root_index,
            signer_index,
        })
    }

    /// The trust domain the roots certify workloads of.
    #[must_use]
    pub fn trust_domain(&self) -> &TrustDomain {
        &self.trust_domain
    }

    /// The version of the file.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Where the deployment says its root keys live. The custody of anything
    /// certified under these roots is never stronger than this.
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.custody
    }

    /// The SHA-256 of the exact bytes that were loaded, which is the digest
    /// to give to [`VersionGuard::accept`](crate::VersionGuard::accept).
    #[must_use]
    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }

    /// Every root key in the file, valid or not.
    #[must_use]
    pub fn roots(&self) -> &[TrustRoot] {
        &self.roots
    }

    /// Every signer entry in the file, valid or not.
    #[must_use]
    pub fn signers(&self) -> &[TrustSigner] {
        &self.signers
    }

    /// The roots of `class` that are in force at `as_of`. More than one root
    /// of a class can be in force at once, while one replaces another.
    pub fn roots_for(
        &self,
        class: RootKeyClass,
        as_of: UnixMillis,
    ) -> impl Iterator<Item = &TrustRoot> + '_ {
        self.roots
            .iter()
            .filter(move |root| root.class == class && root.is_valid_at(as_of))
    }

    /// The signer whose key has this identifier, if the key is unexpired at
    /// `as_of`. The identifier is matched against the key's computed
    /// identifier, so it names a key and nothing else.
    #[must_use]
    pub fn signer_by_key(&self, key_id: &KeyId, as_of: UnixMillis) -> Option<&TrustSigner> {
        self.signer_index
            .get(key_id)
            .and_then(|position| self.signers.get(*position))
            .filter(|signer| signer.is_valid_at(as_of))
    }

    /// The root of `class` with this key identifier, whether or not it is in
    /// force. Certificate verification uses it to find which root signed and
    /// then asks whether that root was in force when it signed.
    pub(crate) fn root_of_class_by_key(
        &self,
        class: RootKeyClass,
        key_id: &KeyId,
    ) -> Option<&TrustRoot> {
        self.root_index
            .get(key_id)
            .and_then(|position| self.roots.get(*position))
            .filter(|root| root.class == class)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tatarus_canon::{from_serde_json, to_canonical_bytes};
    use tatarus_crypto::KeyManager;

    use super::*;
    use crate::testkit::*;

    fn world() -> (Store, Vec<crate::testkit::Person>) {
        (Store::new(), vec![person("alice"), person("bob")])
    }

    fn good_document(store: &Store, people: &[Person]) -> TrustRootsDocument {
        let signers = people
            .iter()
            .map(|p| signer(p, &[Role::PolicySigner], T0.plus(DAY)))
            .collect();
        document(KeyCustody::Evaluation, store.certifying_roots(), signers)
    }

    /// The canonical bytes of a document after `edit` has changed its JSON.
    fn edited_bytes(
        document: &TrustRootsDocument,
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> Vec<u8> {
        let mut json = serde_json::to_value(document).unwrap();
        edit(&mut json);
        to_canonical_bytes(&from_serde_json(&json).unwrap())
    }

    fn load_bytes(bytes: &[u8]) -> Result<TrustRoots, TrustRootsError> {
        TrustRoots::load(bytes, &sha256(bytes))
    }

    #[test]
    fn a_file_with_the_pinned_digest_loads() {
        let (store, people) = world();
        let doc = good_document(&store, &people);
        let bytes = doc.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();
        assert_eq!(roots.version(), 1);
        assert_eq!(roots.trust_domain(), &domain());
        assert_eq!(roots.custody(), KeyCustody::Evaluation);
        assert_eq!(roots.digest(), &sha256(&bytes));
        assert_eq!(roots.roots().len(), 4);
        assert_eq!(roots.signers().len(), 2);
    }

    #[test]
    fn a_digest_of_other_bytes_is_refused() {
        let (store, people) = world();
        let bytes = good_document(&store, &people).to_canonical_bytes().unwrap();
        let wrong = sha256(b"something else");
        assert_eq!(
            TrustRoots::load(&bytes, &wrong).unwrap_err(),
            TrustRootsError::DigestMismatch
        );
    }

    #[test]
    fn changing_any_byte_of_the_file_fails_the_load() {
        let (store, people) = world();
        let bytes = good_document(&store, &people).to_canonical_bytes().unwrap();
        let pinned = sha256(&bytes);
        assert!(TrustRoots::load(&bytes, &pinned).is_ok());
        for position in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[position] ^= 0x01;
            assert_eq!(
                TrustRoots::load(&changed, &pinned).unwrap_err(),
                TrustRootsError::DigestMismatch,
                "byte {position}"
            );
        }
    }

    #[test]
    fn appended_and_removed_bytes_fail_the_load() {
        let (store, people) = world();
        let bytes = good_document(&store, &people).to_canonical_bytes().unwrap();
        let pinned = sha256(&bytes);
        let mut longer = bytes.clone();
        longer.push(b' ');
        assert!(TrustRoots::load(&longer, &pinned).is_err());
        assert!(TrustRoots::load(&bytes[..bytes.len() - 1], &pinned).is_err());
        assert!(TrustRoots::load(&[], &pinned).is_err());
    }

    #[test]
    fn a_file_with_no_root_is_refused() {
        let (_store, people) = world();
        let doc = document(
            KeyCustody::Evaluation,
            Vec::new(),
            vec![signer(&people[0], &[Role::PolicySigner], T0.plus(DAY))],
        );
        assert_eq!(try_load(&doc).unwrap_err(), TrustRootsError::NoRoots);
    }

    #[test]
    fn two_signers_that_share_a_key_are_refused() {
        let (store, people) = world();
        let mut doc = good_document(&store, &people);
        // Bob's entry now carries Alice's key, under Bob's name.
        doc.signers[1].key = people[0].key.public_key();
        assert_eq!(
            try_load(&doc).unwrap_err(),
            TrustRootsError::DuplicateSignerKey
        );
    }

    #[test]
    fn a_signer_with_no_role_is_refused() {
        let (store, people) = world();
        let mut doc = good_document(&store, &people);
        doc.signers[0].roles.clear();
        assert_eq!(
            try_load(&doc).unwrap_err(),
            TrustRootsError::SignerWithoutRole
        );
    }

    #[test]
    fn a_signer_with_an_empty_roles_array_in_the_file_is_refused() {
        let (store, people) = world();
        let doc = good_document(&store, &people);
        let bytes = edited_bytes(&doc, |json| {
            json["signers"][0]["roles"] = serde_json::json!([])
        });
        assert_eq!(
            load_bytes(&bytes).unwrap_err(),
            TrustRootsError::SignerWithoutRole
        );
    }

    #[test]
    fn subjects_are_one_to_128_characters_of_the_allowed_alphabet() {
        let (store, people) = world();
        let doc = good_document(&store, &people);
        let long_ok = "a".repeat(128);
        for ok in ["p", "person:7f3a9c", "A-b_c.d:e", long_ok.as_str()] {
            let bytes = edited_bytes(&doc, |json| json["signers"][0]["subject"] = ok.into());
            assert!(load_bytes(&bytes).is_ok(), "{ok:?}");
        }
        let too_long = "a".repeat(129);
        for bad in [
            "",
            too_long.as_str(),
            "has space",
            "mail@example.com",
            "slash/y",
            "caf\u{e9}",
            "new\nline",
            "nul\u{0}",
        ] {
            let bytes = edited_bytes(&doc, |json| json["signers"][0]["subject"] = bad.into());
            assert!(
                matches!(load_bytes(&bytes), Err(TrustRootsError::Parse(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn an_empty_root_window_is_refused() {
        let (store, people) = world();
        let mut doc = good_document(&store, &people);
        doc.roots[0].not_after = doc.roots[0].not_before;
        assert_eq!(
            try_load(&doc).unwrap_err(),
            TrustRootsError::EmptyRootWindow
        );
        doc.roots[0].not_after = doc.roots[0].not_before.minus(Duration::from_secs(1));
        assert_eq!(
            try_load(&doc).unwrap_err(),
            TrustRootsError::EmptyRootWindow
        );
    }

    #[test]
    fn a_key_may_not_be_listed_twice_or_as_both_root_and_signer() {
        let (store, people) = world();

        let mut twice = good_document(&store, &people);
        let copy = twice.roots[0].clone();
        twice.roots.push(copy);
        assert_eq!(try_load(&twice).unwrap_err(), TrustRootsError::KeyReused);

        // One key certifying two classes would let the holder of one root
        // class act as another.
        let mut two_classes = good_document(&store, &people);
        two_classes.roots[1].key = two_classes.roots[0].key.clone();
        assert_eq!(
            try_load(&two_classes).unwrap_err(),
            TrustRootsError::KeyReused
        );

        let mut both = good_document(&store, &people);
        both.signers[0].key = both.roots[0].key.clone();
        assert_eq!(try_load(&both).unwrap_err(), TrustRootsError::KeyReused);
    }

    #[test]
    fn an_unknown_schema_unknown_members_and_stored_key_ids_are_refused() {
        let (store, people) = world();
        let doc = good_document(&store, &people);

        let mut wrong_schema = doc.clone();
        wrong_schema.schema = "tatarusgate/trust-roots/v2".to_owned();
        assert_eq!(
            try_load(&wrong_schema).unwrap_err(),
            TrustRootsError::Schema
        );

        for edit in [
            (|j: &mut serde_json::Value| j["extra"] = true.into()) as fn(&mut serde_json::Value),
            |j| j["signers"][0]["key_id"] = "forged".into(),
            |j| j["roots"][0]["key_id"] = "forged".into(),
            |j| j["roots"][0]["class"] = "root".into(),
            |j| j["signers"][0]["roles"] = serde_json::json!(["superuser"]),
            |j| j["custody"] = "cloud".into(),
            |j| j["version"] = "one".into(),
        ] {
            let bytes = edited_bytes(&doc, edit);
            assert!(
                matches!(load_bytes(&bytes), Err(TrustRootsError::Parse(_))),
                "{}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }

    #[test]
    fn a_repeated_member_name_is_refused() {
        let (store, people) = world();
        let bytes = good_document(&store, &people).to_canonical_bytes().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let doubled = text.replacen("\"version\":1", "\"version\":1,\"version\":99", 1);
        assert_ne!(doubled, text);
        assert!(matches!(
            load_bytes(doubled.as_bytes()),
            Err(TrustRootsError::Parse(_))
        ));
    }

    #[test]
    fn a_file_larger_than_the_limit_is_refused_before_it_is_read() {
        let (store, people) = world();
        let mut bytes = vec![b' '; 1100 * 1024];
        bytes.extend(good_document(&store, &people).to_canonical_bytes().unwrap());
        assert!(matches!(load_bytes(&bytes), Err(TrustRootsError::Parse(_))));
    }

    #[test]
    fn a_version_the_encoder_cannot_hold_exactly_does_not_round_trip() {
        let (store, people) = world();
        let mut doc = good_document(&store, &people);
        doc.version = u64::MAX;
        assert!(doc.to_canonical_bytes().is_err());
        doc.version = 9_007_199_254_740_991;
        assert_eq!(try_load(&doc).unwrap().version(), 9_007_199_254_740_991);
    }

    #[test]
    fn more_than_one_root_per_class_is_allowed_and_roots_for_filters_by_time() {
        let (store, people) = world();
        let mut doc = good_document(&store, &people);
        // The next issuer root is published before it is used.
        let next = person("next-issuer-root");
        doc.roots.push(TrustRoot {
            class: RootKeyClass::Issuer,
            key: next.key.public_key(),
            not_before: T0.plus(days(50)),
            not_after: T0.plus(days(200)),
        });
        let roots = load(&doc);

        let issuers = |at| roots.roots_for(RootKeyClass::Issuer, at).count();
        assert_eq!(issuers(T0.minus(Duration::from_millis(1))), 0);
        assert_eq!(issuers(T0), 1);
        assert_eq!(
            issuers(T0.plus(days(50)).minus(Duration::from_millis(1))),
            1
        );
        assert_eq!(issuers(T0.plus(days(50))), 2);
        // The first root's window is half open: its end is not inside it.
        assert_eq!(issuers(T0.plus(days(100))), 1);
        assert_eq!(issuers(T0.plus(days(200))), 0);

        // Other classes are untouched.
        assert_eq!(roots.roots_for(RootKeyClass::Freshness, T0).count(), 1);
        assert_eq!(roots.roots_for(RootKeyClass::AgentCard, T0).count(), 0);
    }

    #[test]
    fn signer_by_key_finds_unexpired_signers_by_the_key_they_hold() {
        let (store, people) = world();
        let roots = load(&good_document(&store, &people));
        let alice = people[0].key.public_key().key_id();

        let found = roots.signer_by_key(&alice, T0).unwrap();
        assert_eq!(found.subject, people[0].id);
        assert!(found.has_role(Role::PolicySigner));
        assert!(!found.has_role(Role::KillOperator));

        let last_moment = T0.plus(DAY).minus(Duration::from_millis(1));
        assert!(roots.signer_by_key(&alice, last_moment).is_some());
        assert!(roots.signer_by_key(&alice, T0.plus(DAY)).is_none());

        let stranger = person("stranger").key.public_key().key_id();
        assert!(roots.signer_by_key(&stranger, T0).is_none());
        // A root key is not a signer.
        let root_id = store
            .store
            .root_public_key(RootKeyClass::Issuer)
            .unwrap()
            .key_id();
        assert!(roots.signer_by_key(&root_id, T0).is_none());
    }

    #[test]
    fn one_person_may_have_two_entries_with_different_keys() {
        let (store, people) = world();
        let mut doc = good_document(&store, &people);
        let other_key = second_key(&people[0]);
        doc.signers
            .push(signer(&other_key, &[Role::KillOperator], T0.plus(DAY)));
        let roots = load(&doc);
        assert_eq!(roots.signers().len(), 3);
    }

    #[test]
    fn custody_and_administration_must_name_different_people() {
        let (store, people) = world();
        let mut doc = good_document(&store, &people);
        doc.signers[0].roles = [Role::KeyCustodian].into();
        doc.signers[1].roles = [Role::PlatformAdmin].into();
        assert!(try_load(&doc).is_ok());

        doc.signers[0].roles.insert(Role::PlatformAdmin);
        assert_eq!(
            try_load(&doc).unwrap_err(),
            TrustRootsError::CustodianIsPlatformAdmin
        );

        doc.signers[0].roles.remove(&Role::PlatformAdmin);
        doc.signers[1].subject = doc.signers[0].subject.clone();
        assert_eq!(
            try_load(&doc).unwrap_err(),
            TrustRootsError::CustodianIsPlatformAdmin
        );
    }

    #[test]
    fn the_largest_file_the_tooling_can_write_can_be_loaded() {
        // MAX_SIGNERS and MAX_ROOTS are the documented ceilings, so a file at
        // those ceilings, with the longest subjects and largest role sets, has to
        // fit the parser's limits. Otherwise the tooling would write files
        // that every node refuses.
        let (store, people) = world();
        let mut doc = good_document(&store, &people);
        let roles: Vec<Role> = Role::ALL
            .into_iter()
            .filter(|role| *role != Role::KeyCustodian)
            .collect();
        doc.signers = (0..MAX_SIGNERS)
            .map(|index| {
                let mut entry = person("x");
                entry.id = PersonId::parse(&format!("{index:a>128}")).unwrap();
                signer(&entry, &roles, T0.plus(DAY))
            })
            .collect();
        let template = doc.roots[0].clone();
        doc.roots = (0..MAX_ROOTS)
            .map(|_| TrustRoot {
                key: person("root").key.public_key(),
                ..template.clone()
            })
            .collect();
        let loaded = try_load(&doc).unwrap();
        assert_eq!(loaded.signers().len(), MAX_SIGNERS);
        assert_eq!(loaded.roots().len(), MAX_ROOTS);
    }

    #[test]
    fn too_many_roots_and_too_many_signers_are_refused() {
        let (store, people) = world();
        let mut doc = good_document(&store, &people);
        let filler = signer(&people[0], &[Role::PolicySigner], T0.plus(DAY));
        doc.signers = vec![filler; MAX_SIGNERS + 1];
        assert_eq!(try_load(&doc).unwrap_err(), TrustRootsError::TooManySigners);

        let mut doc = good_document(&store, &people);
        let root = doc.roots[0].clone();
        doc.roots = vec![root; MAX_ROOTS + 1];
        assert_eq!(try_load(&doc).unwrap_err(), TrustRootsError::TooManyRoots);
    }

    #[test]
    fn custody_and_administration_refuse_case_variants_of_same_person() {
        let (store, people) = world();
        let mut doc = good_document(&store, &people);
        doc.signers[0].subject = PersonId::parse("person:Alice").unwrap();
        doc.signers[0].roles = [Role::KeyCustodian].into();
        doc.signers[1].subject = PersonId::parse("person:alice").unwrap();
        doc.signers[1].roles = [Role::PlatformAdmin].into();
        assert_eq!(
            try_load(&doc).unwrap_err(),
            TrustRootsError::CustodianIsPlatformAdmin
        );

        doc.signers[1].subject = PersonId::parse("PERSON:ALICE").unwrap();
        assert_eq!(
            try_load(&doc).unwrap_err(),
            TrustRootsError::CustodianIsPlatformAdmin
        );
    }
}
