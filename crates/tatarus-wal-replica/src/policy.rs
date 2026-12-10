//! The signed access policy of one cluster's replicas.
//!
//! ADR 0015 has each internal server authorise "each endpoint by the
//! caller's SPIFFE ID against an allowlist from signed configuration", and
//! deny by default. For a Receipt WAL replica that allowlist is a
//! [`WalAccess`]: which workloads may write which kinds of statement, which
//! may record what a person decided became of a call, and which may read.
//! This module reads it from a document that a platform administrator signed
//! for one cluster, the way the revocation authority reads its reader policy.
//!
//! # The document
//!
//! A DSSE envelope of type [`payload_type::WAL_ACCESS`] over the canonical
//! JSON of:
//!
//! ```text
//! {
//!   "version": 4,
//!   "cluster": "receipts-eu-1",
//!   "replicas": ["spiffe://example.org/ns/tatarus-system/sa/wal-0", ...],
//!   "writers": [
//!     {"workload": "spiffe://example.org/ns/gateway/sa/engine",
//!      "kinds": ["dispatch_intent", "dispatch_outcome"]},
//!     {"workload": "spiffe://example.org/ns/tatarus-system/sa/token-service",
//!      "kinds": ["mint_record", "approval_use"]}
//!   ],
//!   "resolvers": ["spiffe://example.org/ns/tatarus-system/sa/resolver"],
//!   "readers": ["spiffe://example.org/ns/tatarus-system/sa/audit-ledger"]
//! }
//! ```
//!
//! Every member is required and no other member is read: a document that
//! carries one this version does not know (an `audit_mode`, say) is refused,
//! not obeyed in part.
//!
//! # What is checked
//!
//! [`WalAccessPolicy::verify`] accepts the document only when all of these
//! hold, in this order:
//!
//! 1. the envelope's type is [`payload_type::WAL_ACCESS`] and at least
//!    [`MIN_SIGNERS`] platform administrator named in the pinned trust roots
//!    signed it, with a key unexpired at the replica's clock;
//! 2. it is for the cluster this replica serves, and lists this replica
//!    among the cluster's replicas;
//! 3. every workload it names is in the trust domain of the trust roots, and
//!    none is named twice in one list;
//! 4. every writer is granted at least one kind, and no kind twice;
//! 5. no replica is granted anything: a replica stores records, and the
//!    record of a call must not be written or read by the store that holds
//!    it;
//! 6. no resolver is also a writer: a person's decision on an unknown outcome
//!    must come from a workload that writes nothing else (see
//!    [`tatarus_wal::access`]);
//! 7. its version is not lower than the highest this replica accepted for
//!    the cluster, and a version accepted before comes back with the same
//!    bytes ([`VersionGuard`]). Only then is it used.
//!
//! One administrator's signature is enough, as for the reader policy. The
//! grant is not the only check on what a replica stores: the replica also
//! requires a record's node certificate chain to verify against the enrolment
//! root and to name the caller, and a reader of the log applies its own
//! grant again before a record is reconciled.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use tatarus_core::{SpiffeId, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::{
    Role, RollbackError, StatementError, TrustRoots, VersionGuard, payload_type, verify_and_parse,
};
use tatarus_wal::{StatementKind, WalAccess};

/// The kind of document under which the version guard records the policies
/// it accepted. The scope is the cluster.
pub const VERSION_KIND: &str = "wal-access";

/// How many platform administrators must sign a policy.
pub const MIN_SIGNERS: usize = 1;

/// The longest cluster name: a DNS label.
const MAX_CLUSTER_NAME: usize = 63;

/// Whether `name` can name a cluster: 1 to 63 lowercase ASCII letters, digits
/// and hyphens, not starting or ending with a hyphen.
///
/// The name scopes the version guard's record and is compared byte for byte
/// with the policy's, so it has exactly one spelling.
#[must_use]
pub fn is_cluster_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_CLUSTER_NAME
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u64,
    cluster: String,
    replicas: Vec<SpiffeId>,
    writers: Vec<WriterGrant>,
    resolvers: Vec<SpiffeId>,
    readers: Vec<SpiffeId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriterGrant {
    workload: SpiffeId,
    kinds: Vec<StatementKind>,
}

/// A replica's grants, from a policy that passed every check of
/// [`WalAccessPolicy::verify`] and whose version the replica has durably
/// accepted.
#[derive(Debug)]
pub struct WalAccessPolicy {
    version: u64,
    access: WalAccess,
}

/// Why a WAL access policy was refused.
#[derive(Debug, thiserror::Error)]
pub enum WalAccessPolicyError {
    /// The cluster this replica was told to serve cannot name a cluster.
    #[error(
        "{0:?} is not a cluster name: 1 to 63 lowercase letters, digits and hyphens, not \
         starting or ending with a hyphen"
    )]
    ClusterName(String),
    /// The envelope is of another type, is not signed by enough platform
    /// administrators of the pinned trust roots, or its payload is not a
    /// policy.
    #[error("the signature or the payload of the WAL access policy is not valid: {0}")]
    Statement(#[from] StatementError),
    /// The policy is for another cluster.
    #[error("the WAL access policy is for cluster {found:?}, and this replica serves {expected:?}")]
    Cluster {
        /// The cluster this replica serves.
        expected: String,
        /// The cluster the policy names.
        found: String,
    },
    /// The policy does not list this replica among the cluster's replicas.
    #[error("the WAL access policy does not list this replica, {0}, among the cluster's replicas")]
    NotAReplica(SpiffeId),
    /// The policy names a workload outside the trust domain of the roots.
    #[error("the WAL access policy names {0}, outside the trust domain of the trust roots")]
    OutsideTrustDomain(SpiffeId),
    /// The policy names a workload twice in one list.
    #[error("the WAL access policy names {0} twice in one list")]
    Repeated(SpiffeId),
    /// The policy lists a writer with no kind of statement.
    #[error("the WAL access policy grants the writer {0} no kind of statement")]
    NoKinds(SpiffeId),
    /// The policy grants a writer the same kind twice.
    #[error("the WAL access policy grants {workload} the kind {kind} twice")]
    RepeatedKind {
        /// The writer.
        workload: SpiffeId,
        /// The kind it repeats.
        kind: StatementKind,
    },
    /// The policy grants one of the cluster's replicas something.
    #[error(
        "the WAL access policy grants the replica {0} access: a replica stores records and \
         neither writes nor reads them"
    )]
    ReplicaGranted(SpiffeId),
    /// The policy makes a workload both a writer and a resolver.
    #[error(
        "the WAL access policy makes {0} both a writer and a resolver: a person's decision must \
         come from a workload that writes nothing else"
    )]
    ResolverWrites(SpiffeId),
    /// The version guard refused the policy's version, or could not record
    /// it durably.
    #[error("the version of the WAL access policy was refused: {0}")]
    Version(#[from] RollbackError),
}

impl WalAccessPolicy {
    /// Verifies `envelope` as the access policy of `replica`, in `cluster`,
    /// against the pinned `roots` at `now`, and records its version in
    /// `versions`.
    ///
    /// The checks are listed in the [module](self) documentation. The
    /// version guard moves only once every other check has passed, so a
    /// refused document leaves the guard as it was.
    ///
    /// # Errors
    /// Returns [`WalAccessPolicyError`] for the first check that fails.
    pub fn verify(
        envelope: &Envelope,
        roots: &TrustRoots,
        versions: &VersionGuard,
        cluster: &str,
        replica: &SpiffeId,
        now: UnixMillis,
    ) -> Result<Self, WalAccessPolicyError> {
        if !is_cluster_name(cluster) {
            return Err(WalAccessPolicyError::ClusterName(cluster.to_owned()));
        }
        let (document, statement) = verify_and_parse::<Document>(
            envelope,
            roots,
            payload_type::WAL_ACCESS,
            Role::PlatformAdmin,
            MIN_SIGNERS,
            now,
        )?;
        if document.cluster != cluster {
            return Err(WalAccessPolicyError::Cluster {
                expected: cluster.to_owned(),
                found: document.cluster,
            });
        }

        let trust_domain = roots.trust_domain().as_str();
        let outsider = document
            .replicas
            .iter()
            .chain(document.writers.iter().map(|grant| &grant.workload))
            .chain(&document.resolvers)
            .chain(&document.readers)
            .find(|id| id.trust_domain() != trust_domain);
        if let Some(outsider) = outsider {
            return Err(WalAccessPolicyError::OutsideTrustDomain(outsider.clone()));
        }

        let replicas = distinct(document.replicas)?;
        if !replicas.contains(replica) {
            return Err(WalAccessPolicyError::NotAReplica(replica.clone()));
        }
        let mut writers: BTreeMap<SpiffeId, BTreeSet<StatementKind>> = BTreeMap::new();
        for grant in document.writers {
            if grant.kinds.is_empty() {
                return Err(WalAccessPolicyError::NoKinds(grant.workload));
            }
            let mut kinds = BTreeSet::new();
            for kind in grant.kinds {
                if !kinds.insert(kind) {
                    return Err(WalAccessPolicyError::RepeatedKind {
                        workload: grant.workload,
                        kind,
                    });
                }
            }
            match writers.entry(grant.workload) {
                Entry::Occupied(taken) => {
                    return Err(WalAccessPolicyError::Repeated(taken.key().clone()));
                }
                Entry::Vacant(free) => {
                    free.insert(kinds);
                }
            }
        }
        let resolvers = distinct(document.resolvers)?;
        let readers = distinct(document.readers)?;

        let granted_replica = replicas.iter().find(|id| {
            writers.contains_key(*id) || resolvers.contains(*id) || readers.contains(*id)
        });
        if let Some(granted) = granted_replica {
            return Err(WalAccessPolicyError::ReplicaGranted(granted.clone()));
        }
        if let Some(both) = resolvers.iter().find(|id| writers.contains_key(*id)) {
            return Err(WalAccessPolicyError::ResolverWrites(both.clone()));
        }

        // Last: a document refused above must not move the guard.
        versions.accept(
            VERSION_KIND,
            cluster,
            document.version,
            &statement.payload_digest(),
        )?;

        let access = writers
            .into_iter()
            .fold(WalAccess::new(), |access, (workload, kinds)| {
                access.allow_writer(workload, kinds)
            });
        let access = resolvers
            .into_iter()
            .fold(access, WalAccess::allow_resolver);
        let access = readers.into_iter().fold(access, WalAccess::allow_reader);
        Ok(Self {
            version: document.version,
            access,
        })
    }

    /// The version of the policy.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The grants, for the replica's configuration.
    #[must_use]
    pub fn into_access(self) -> WalAccess {
        self.access
    }
}

/// The identities of one list of the document, refusing one named twice.
fn distinct(ids: Vec<SpiffeId>) -> Result<BTreeSet<SpiffeId>, WalAccessPolicyError> {
    let mut seen = BTreeSet::new();
    for id in ids {
        if seen.contains(&id) {
            return Err(WalAccessPolicyError::Repeated(id));
        }
        seen.insert(id);
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{Value, json};
    use tatarus_canon::canonical_bytes_of;
    use tatarus_core::{KeyCustody, PersonId, TrustDomain};
    use tatarus_crypto::keymanager::RootKeyClass;
    use tatarus_crypto::{SignatureAlgorithm, Signer, SigningKey, sha256};
    use tatarus_trust::{TrustRoot, TrustRootsDocument, TrustSigner, sign_statement};
    use tempfile::TempDir;

    use super::*;

    const NOW: UnixMillis = UnixMillis(1_800_000_000_000);
    const CLUSTER: &str = "receipts-eu-1";
    const DOMAIN: &str = "wal.example";

    fn id(account: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{account}")).unwrap()
    }

    fn replica() -> SpiffeId {
        id("wal-0")
    }

    struct World {
        _dir: TempDir,
        roots: TrustRoots,
        admin: SigningKey,
        reviewer: SigningKey,
        versions: VersionGuard,
    }

    fn world() -> World {
        let dir = TempDir::new().unwrap();
        let day = Duration::from_secs(24 * 60 * 60);
        let root = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let admin = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let signer = |key: &SigningKey, subject: &str, role: Role| TrustSigner {
            subject: PersonId::parse(subject).unwrap(),
            key: key.public_key(),
            roles: [role].into(),
            not_after: NOW.plus(day),
        };
        let document = TrustRootsDocument::new(
            TrustDomain::parse(DOMAIN).unwrap(),
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::Enrolment,
                key: root.public_key(),
                not_before: NOW.minus(day),
                not_after: NOW.plus(day),
            }],
            vec![
                signer(&admin, "person:4a1c0001", Role::PlatformAdmin),
                signer(&reviewer, "person:4a1c0002", Role::PolicySigner),
            ],
        );
        let bytes = document.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();
        let versions = VersionGuard::open(&dir.path().join("versions.json")).unwrap();
        World {
            _dir: dir,
            roots,
            admin,
            reviewer,
            versions,
        }
    }

    /// A policy a deployment would sign: an engine that writes intents and
    /// outcomes, a Token Service that writes mints, a resolver and an
    /// auditor, for three replicas.
    fn document(version: u64) -> Value {
        json!({
            "version": version,
            "cluster": CLUSTER,
            "replicas": [id("wal-0"), id("wal-1"), id("wal-2")],
            "writers": [
                {"workload": id("engine"), "kinds": ["dispatch_intent", "dispatch_outcome"]},
                {"workload": id("token-service"), "kinds": ["mint_record", "approval_use"]},
            ],
            "resolvers": [id("resolver")],
            "readers": [id("auditor")],
        })
    }

    fn signed(payload: &Value, payload_type: &str, signers: &[&dyn Signer]) -> Envelope {
        sign_statement(payload_type, &canonical_bytes_of(payload).unwrap(), signers).unwrap()
    }

    fn by_admin(world: &World, payload: &Value) -> Envelope {
        signed(payload, payload_type::WAL_ACCESS, &[&world.admin])
    }

    fn verify(world: &World, envelope: &Envelope) -> Result<WalAccessPolicy, WalAccessPolicyError> {
        WalAccessPolicy::verify(
            envelope,
            &world.roots,
            &world.versions,
            CLUSTER,
            &replica(),
            NOW,
        )
    }

    /// `document(1)` with `member` replaced by `value`.
    fn with(member: &str, value: Value) -> Value {
        let mut payload = document(1);
        payload
            .as_object_mut()
            .unwrap()
            .insert(member.to_owned(), value);
        payload
    }

    #[test]
    fn a_signed_policy_grants_exactly_what_it_lists() {
        let w = world();
        let policy = verify(&w, &by_admin(&w, &document(1))).unwrap();
        assert_eq!(policy.version(), 1);
        let access = policy.into_access();

        let engine = id("engine");
        assert!(access.may_write_kind(&engine, StatementKind::DispatchIntent));
        assert!(access.may_write_kind(&engine, StatementKind::DispatchOutcome));
        assert!(!access.may_write_kind(&engine, StatementKind::MintRecord));
        assert!(!access.may_read(&engine));

        let tokens = id("token-service");
        assert!(access.may_write_kind(&tokens, StatementKind::MintRecord));
        assert!(access.may_write_kind(&tokens, StatementKind::ApprovalUse));
        assert!(!access.may_write_kind(&tokens, StatementKind::DispatchIntent));

        // A resolver's grant reaches outcomes and nothing else.
        let resolver = id("resolver");
        assert!(access.may_write_kind(&resolver, StatementKind::DispatchOutcome));
        assert!(!access.may_write_kind(&resolver, StatementKind::DispatchIntent));

        let auditor = id("auditor");
        assert!(access.may_read(&auditor));
        assert!(!access.is_writer(&auditor));

        // Nobody else, and no replica, may do anything.
        for nobody in [id("wal-0"), id("wal-1"), id("stranger")] {
            assert!(!access.is_writer(&nobody), "{nobody}");
            assert!(!access.may_read(&nobody), "{nobody}");
            assert!(!access.may_see_health(&nobody), "{nobody}");
        }
    }

    #[test]
    fn a_policy_with_no_grants_denies_everyone() {
        let w = world();
        let empty = json!({
            "version": 1, "cluster": CLUSTER, "replicas": [replica()],
            "writers": [], "resolvers": [], "readers": [],
        });
        let access = verify(&w, &by_admin(&w, &empty)).unwrap().into_access();
        assert_eq!(access, WalAccess::new());
    }

    #[test]
    fn a_policy_not_signed_by_a_platform_administrator_of_the_roots_is_refused() {
        let w = world();
        let stranger = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let payload = document(1);
        // A key the roots do not name, and a signer of the roots who holds
        // another role.
        for envelope in [
            signed(&payload, payload_type::WAL_ACCESS, &[&stranger]),
            signed(&payload, payload_type::WAL_ACCESS, &[&w.reviewer]),
        ] {
            assert!(matches!(
                verify(&w, &envelope),
                Err(WalAccessPolicyError::Statement(_))
            ));
        }
        // Nothing was accepted, so the first good policy is still version 1.
        assert!(w.versions.highest(VERSION_KIND, CLUSTER).unwrap().is_none());
        verify(&w, &by_admin(&w, &payload)).unwrap();
    }

    #[test]
    fn a_platform_administrators_signature_over_another_kind_of_document_is_refused() {
        let w = world();
        // The revocation authority's reader policy has the administrator's
        // signature too, and must not be read as a WAL policy.
        let envelope = signed(&document(1), payload_type::REVOCATION_READERS, &[&w.admin]);
        assert!(matches!(
            verify(&w, &envelope),
            Err(WalAccessPolicyError::Statement(StatementError::PayloadType))
        ));
    }

    #[test]
    fn a_signer_whose_key_expired_cannot_sign_a_policy() {
        let w = world();
        let envelope = by_admin(&w, &document(1));
        let later = NOW.plus(Duration::from_secs(2 * 24 * 60 * 60));
        assert!(matches!(
            WalAccessPolicy::verify(&envelope, &w.roots, &w.versions, CLUSTER, &replica(), later),
            Err(WalAccessPolicyError::Statement(_))
        ));
    }

    #[test]
    fn a_member_this_version_does_not_know_is_refused_and_not_ignored() {
        let w = world();
        for (member, value) in [
            ("audit_mode", json!(true)),
            ("enforcement_mode", json!("log_only")),
        ] {
            let envelope = by_admin(&w, &with(member, value));
            assert!(
                matches!(
                    verify(&w, &envelope),
                    Err(WalAccessPolicyError::Statement(_))
                ),
                "{member}"
            );
        }
        let mut writer = document(1);
        writer["writers"][0]["audit_mode"] = json!(true);
        assert!(matches!(
            verify(&w, &by_admin(&w, &writer)),
            Err(WalAccessPolicyError::Statement(_))
        ));
        let mut missing = document(1);
        missing.as_object_mut().unwrap().remove("readers");
        assert!(matches!(
            verify(&w, &by_admin(&w, &missing)),
            Err(WalAccessPolicyError::Statement(_))
        ));
    }

    #[test]
    fn a_statement_kind_that_does_not_exist_is_refused() {
        let w = world();
        let mut payload = document(1);
        payload["writers"][0]["kinds"] = json!(["dispatch_intent", "everything"]);
        assert!(matches!(
            verify(&w, &by_admin(&w, &payload)),
            Err(WalAccessPolicyError::Statement(_))
        ));
    }

    #[test]
    fn a_policy_for_another_cluster_is_refused() {
        let w = world();
        let envelope = by_admin(&w, &with("cluster", json!("receipts-us-1")));
        assert!(matches!(
            verify(&w, &envelope),
            Err(WalAccessPolicyError::Cluster { found, .. }) if found == "receipts-us-1"
        ));
    }

    #[test]
    fn a_policy_that_does_not_list_this_replica_is_refused() {
        let w = world();
        let envelope = by_admin(&w, &with("replicas", json!([id("wal-1"), id("wal-2")])));
        assert!(matches!(
            verify(&w, &envelope),
            Err(WalAccessPolicyError::NotAReplica(this)) if this == replica()
        ));
    }

    #[test]
    fn a_workload_outside_the_trust_domain_is_refused_wherever_it_is_named() {
        let w = world();
        let foreign =
            SpiffeId::parse("spiffe://other.example/ns/tatarus-system/sa/engine").unwrap();
        let cases = [
            ("replicas", json!([replica(), foreign])),
            (
                "writers",
                json!([{"workload": foreign, "kinds": ["dispatch_intent"]}]),
            ),
            ("resolvers", json!([foreign])),
            ("readers", json!([foreign])),
        ];
        for (member, value) in cases {
            let envelope = by_admin(&w, &with(member, value));
            assert!(
                matches!(
                    verify(&w, &envelope),
                    Err(WalAccessPolicyError::OutsideTrustDomain(named)) if named == foreign
                ),
                "{member}"
            );
        }
    }

    #[test]
    fn a_workload_named_twice_in_one_list_is_refused() {
        let w = world();
        let cases = [
            ("replicas", json!([replica(), replica()])),
            (
                "writers",
                json!([
                    {"workload": id("engine"), "kinds": ["dispatch_intent"]},
                    {"workload": id("engine"), "kinds": ["dispatch_outcome"]},
                ]),
            ),
            ("resolvers", json!([id("resolver"), id("resolver")])),
            ("readers", json!([id("auditor"), id("auditor")])),
        ];
        for (member, value) in cases {
            let envelope = by_admin(&w, &with(member, value));
            assert!(
                matches!(
                    verify(&w, &envelope),
                    Err(WalAccessPolicyError::Repeated(_))
                ),
                "{member}"
            );
        }
    }

    #[test]
    fn a_writer_needs_at_least_one_kind_and_each_kind_once() {
        let w = world();
        let none = with("writers", json!([{"workload": id("engine"), "kinds": []}]));
        assert!(matches!(
            verify(&w, &by_admin(&w, &none)),
            Err(WalAccessPolicyError::NoKinds(writer)) if writer == id("engine")
        ));
        let twice = with(
            "writers",
            json!([{"workload": id("engine"), "kinds": ["dispatch_intent", "dispatch_intent"]}]),
        );
        assert!(matches!(
            verify(&w, &by_admin(&w, &twice)),
            Err(WalAccessPolicyError::RepeatedKind {
                kind: StatementKind::DispatchIntent,
                ..
            })
        ));
    }

    #[test]
    fn a_replica_of_the_cluster_cannot_be_granted_anything() {
        let w = world();
        let peer = id("wal-1");
        let cases = [
            (
                "writers",
                json!([{"workload": peer, "kinds": ["dispatch_intent"]}]),
            ),
            ("resolvers", json!([peer])),
            ("readers", json!([peer])),
        ];
        for (member, value) in cases {
            let envelope = by_admin(&w, &with(member, value));
            assert!(
                matches!(
                    verify(&w, &envelope),
                    Err(WalAccessPolicyError::ReplicaGranted(granted)) if granted == peer
                ),
                "{member}"
            );
        }
    }

    #[test]
    fn a_resolver_cannot_also_be_a_writer() {
        let w = world();
        // The engine recording a person's decision could close its own
        // operations as decided.
        let envelope = by_admin(&w, &with("resolvers", json!([id("engine")])));
        assert!(matches!(
            verify(&w, &envelope),
            Err(WalAccessPolicyError::ResolverWrites(both)) if both == id("engine")
        ));
    }

    #[test]
    fn an_older_policy_or_another_document_of_an_accepted_version_is_refused() {
        let w = world();
        let two = by_admin(&w, &document(2));
        verify(&w, &two).unwrap();
        // The same document again is a restart.
        verify(&w, &two).unwrap();
        assert!(matches!(
            verify(&w, &by_admin(&w, &document(1))),
            Err(WalAccessPolicyError::Version(RollbackError::Rollback {
                presented: 1,
                highest: 2
            }))
        ));
        let mut other = document(2);
        other["readers"] = json!([id("auditor"), id("someone-else")]);
        assert!(matches!(
            verify(&w, &by_admin(&w, &other)),
            Err(WalAccessPolicyError::Version(
                RollbackError::ConflictingDigest { version: 2 }
            ))
        ));
        verify(&w, &by_admin(&w, &document(3))).unwrap();
    }

    #[test]
    fn a_policy_refused_for_its_scope_does_not_move_the_version_guard() {
        let w = world();
        // One document for each check that follows the signature, each at a
        // version above the one accepted afterwards.
        let refused = [
            ("cluster", json!("receipts-us-1")),
            ("replicas", json!([id("wal-1")])),
            ("readers", json!([id("auditor"), id("auditor")])),
            ("writers", json!([{"workload": id("engine"), "kinds": []}])),
            ("readers", json!([id("wal-1")])),
            ("resolvers", json!([id("engine")])),
        ];
        for (member, value) in refused {
            let mut payload = with(member, value);
            payload["version"] = json!(7);
            assert!(verify(&w, &by_admin(&w, &payload)).is_err(), "{member}");
            assert!(
                w.versions.highest(VERSION_KIND, CLUSTER).unwrap().is_none(),
                "{member}"
            );
        }
        // So a lower version is still accepted.
        verify(&w, &by_admin(&w, &document(1))).unwrap();
    }

    #[test]
    fn cluster_names_have_one_spelling() {
        for name in ["receipts-eu-1", "a", "0", &"a".repeat(63)] {
            assert!(is_cluster_name(name), "{name}");
        }
        for name in [
            "",
            "-receipts",
            "receipts-",
            "Receipts",
            "receipts_eu",
            "receipts.eu",
            "receipts eu",
            "receipts/eu",
            &"a".repeat(64),
        ] {
            assert!(!is_cluster_name(name), "{name:?}");
        }
        let w = world();
        assert!(matches!(
            WalAccessPolicy::verify(
                &by_admin(&w, &document(1)),
                &w.roots,
                &w.versions,
                "Receipts",
                &replica(),
                NOW
            ),
            Err(WalAccessPolicyError::ClusterName(_))
        ));
    }
}
