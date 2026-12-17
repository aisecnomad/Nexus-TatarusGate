//! The signed access document: what a replica takes its grants from.
//!
//! Each refusal is checked for its own reason, so that a document refused by
//! accident (a fixture that did not sign, say) does not pass for one refused
//! on purpose.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::Serialize;
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{KeyCustody, PersonId, SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::keymanager::RootKeyClass;
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_trust::{
    Role, RollbackError, StatementError, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner,
    VersionGuard, payload_type, sign_statement,
};
use tatarus_wal::{ACCESS_PAYLOAD_TYPE, AccessDocumentError, SignedAccess, StatementKind};
use tempfile::TempDir;

use crate::common::{
    NOW, engine, intent, outcome, resolver, revocation_service, spiffe, token_service, trust_domain,
};

const DEPLOYMENT: &str = "cluster-a";

fn replica(n: usize) -> SpiffeId {
    spiffe("tatarus-system", &format!("wal-{n}"))
}

fn auditor() -> SpiffeId {
    spiffe("tatarus-system", "auditor")
}

#[derive(Serialize, Clone)]
struct Grant {
    workload: SpiffeId,
    kinds: Vec<StatementKind>,
}

#[derive(Serialize, Clone)]
struct Doc {
    version: u64,
    deployment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_before: Option<UnixMillis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_after: Option<UnixMillis>,
    replicas: Vec<SpiffeId>,
    writers: Vec<Grant>,
    resolvers: Vec<SpiffeId>,
    readers: Vec<SpiffeId>,
}

/// The document a deployment of three replicas would sign.
fn doc(version: u64) -> Doc {
    Doc {
        version,
        deployment: DEPLOYMENT.to_owned(),
        not_before: None,
        not_after: None,
        replicas: (0..3).map(replica).collect(),
        writers: vec![
            Grant {
                workload: engine(),
                kinds: vec![
                    StatementKind::DispatchIntent,
                    StatementKind::DispatchOutcome,
                ],
            },
            Grant {
                workload: token_service(),
                kinds: vec![StatementKind::MintRecord, StatementKind::ApprovalUse],
            },
            Grant {
                workload: revocation_service(),
                kinds: vec![StatementKind::RevocationAccepted],
            },
        ],
        resolvers: vec![resolver()],
        readers: vec![auditor()],
    }
}

/// Pinned roots with one platform administrator and one policy signer.
struct Authority {
    roots: TrustRoots,
    admin: SigningKey,
    policy_signer: SigningKey,
}

impl Authority {
    fn new() -> Self {
        Self::in_domain(trust_domain())
    }

    fn in_domain(domain: TrustDomain) -> Self {
        let admin = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let policy_signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let root = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let day = Duration::from_secs(24 * 60 * 60);
        let signer = |name: &str, key: &SigningKey, role: Role| TrustSigner {
            subject: PersonId::parse(name).unwrap(),
            key: key.public_key(),
            roles: BTreeSet::from([role]),
            not_after: NOW.plus(day),
        };
        let bytes = TrustRootsDocument::new(
            domain,
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::Issuer,
                key: root.public_key(),
                not_before: NOW.minus(day),
                not_after: NOW.plus(day),
            }],
            vec![
                signer("person:admin", &admin, Role::PlatformAdmin),
                signer("person:policy", &policy_signer, Role::PolicySigner),
            ],
        )
        .to_canonical_bytes()
        .unwrap();
        Self {
            roots: TrustRoots::load(&bytes, &sha256(&bytes)).unwrap(),
            admin,
            policy_signer,
        }
    }

    fn sign<T: Serialize>(&self, document: &T) -> Envelope {
        let payload = canonical_bytes_of(document).unwrap();
        sign_statement(ACCESS_PAYLOAD_TYPE, &payload, &[&self.admin]).unwrap()
    }

    fn verify<T: Serialize>(&self, document: &T) -> Result<SignedAccess, AccessDocumentError> {
        SignedAccess::verify(&self.sign(document), &self.roots, NOW)
    }
}

fn guard(dir: &TempDir) -> VersionGuard {
    VersionGuard::open(&dir.path().join("versions.json")).unwrap()
}

#[test]
fn the_signed_validity_window_includes_the_start_and_excludes_the_end() {
    let authority = Authority::new();
    let mut document = doc(4);
    let later = NOW.plus(Duration::from_millis(1));
    document.not_before = Some(later);
    assert!(matches!(
        authority.verify(&document),
        Err(AccessDocumentError::NotYetValid)
    ));

    document.not_before = Some(NOW);
    document.not_after = Some(later);
    let verified = authority.verify(&document).unwrap();
    assert!(matches!(
        verified.check_valid_at(later),
        Err(AccessDocumentError::Expired)
    ));

    document.not_after = Some(NOW);
    assert!(matches!(
        authority.verify(&document),
        Err(AccessDocumentError::Validity)
    ));
    document.not_before = None;
    assert!(matches!(
        authority.verify(&document),
        Err(AccessDocumentError::Expired)
    ));
}

#[test]
fn a_signed_document_gives_each_workload_its_own_grant_and_no_other() {
    let authority = Authority::new();
    let dir = TempDir::new().unwrap();
    let signed = authority.verify(&doc(4)).unwrap();
    assert_eq!(signed.version(), 4);
    assert_eq!(signed.deployment(), DEPLOYMENT);
    let access = signed
        .accept_for(DEPLOYMENT, &replica(1), &guard(&dir))
        .unwrap();

    let an_intent = tatarus_wal::Statement::Intent(intent(&engine(), 1, NOW));
    let an_outcome = tatarus_wal::Statement::Outcome(outcome(
        &engine(),
        1,
        NOW,
        tatarus_core::Outcome::Committed,
    ));
    assert!(access.may_write(&engine(), &an_intent));
    assert!(access.may_write(&engine(), &an_outcome));
    // The Token Service writes mint records, and an enforcement point's
    // statements are not among its grants.
    assert!(access.may_write_kind(&token_service(), StatementKind::MintRecord));
    assert!(!access.may_write(&token_service(), &an_intent));
    assert!(!access.may_write_kind(&engine(), StatementKind::MintRecord));
    // A reader reads and writes nothing; a replica does neither.
    assert!(access.may_read(&auditor()));
    assert!(!access.is_writer(&auditor()));
    assert!(!access.may_read(&engine()));
    for n in 0..3 {
        assert!(!access.is_writer(&replica(n)));
        assert!(!access.may_read(&replica(n)));
    }
    // A workload the document does not name may do nothing at all.
    let stranger = spiffe("agents", "assistant");
    assert!(!access.is_writer(&stranger));
    assert!(!access.may_read(&stranger));
    assert!(!access.may_see_health(&stranger));
}

#[test]
fn a_document_nobody_with_the_role_signed_is_refused() {
    let authority = Authority::new();
    let payload = canonical_bytes_of(&doc(1)).unwrap();

    // Signed by a person who holds another role. A key without the role is
    // not offered to the signature check, so no signature verifies.
    let by_policy_signer =
        sign_statement(ACCESS_PAYLOAD_TYPE, &payload, &[&authority.policy_signer]).unwrap();
    assert!(matches!(
        SignedAccess::verify(&by_policy_signer, &authority.roots, NOW),
        Err(AccessDocumentError::Statement(StatementError::Dsse(_)))
    ));
    // The same person's signature next to the administrator's adds nothing
    // and takes nothing away.
    let by_both = sign_statement(
        ACCESS_PAYLOAD_TYPE,
        &payload,
        &[&authority.policy_signer, &authority.admin],
    )
    .unwrap();
    SignedAccess::verify(&by_both, &authority.roots, NOW).unwrap();

    // Signed by a key the roots do not hold at all.
    let outsider = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let by_outsider = sign_statement(ACCESS_PAYLOAD_TYPE, &payload, &[&outsider]).unwrap();
    assert!(matches!(
        SignedAccess::verify(&by_outsider, &authority.roots, NOW),
        Err(AccessDocumentError::Statement(_))
    ));

    // Signed after the administrator's key expired.
    let late = NOW.plus(Duration::from_secs(2 * 24 * 60 * 60));
    assert!(matches!(
        SignedAccess::verify(&authority.sign(&doc(1)), &authority.roots, late),
        Err(AccessDocumentError::Statement(_))
    ));
}

#[test]
fn a_document_changed_after_signing_is_refused() {
    let authority = Authority::new();
    let mut envelope = authority.sign(&doc(1));
    // The same grants with the auditor made a writer of mint records: the
    // signature is over the bytes the administrator saw, not these.
    let mut widened = doc(1);
    widened.writers.push(Grant {
        workload: auditor(),
        kinds: vec![StatementKind::MintRecord],
    });
    envelope.payload = canonical_bytes_of(&widened).unwrap();
    assert!(matches!(
        SignedAccess::verify(&envelope, &authority.roots, NOW),
        Err(AccessDocumentError::Statement(StatementError::Dsse(_)))
    ));
}

/// What a replica is given is a file, and [`SignedAccess::load`] is the only
/// way in. A file that is the canonical form of a good envelope is read as
/// the document it holds.
#[test]
fn a_file_is_loaded_as_the_document_it_holds() {
    let authority = Authority::new();
    let envelope = authority.sign(&doc(7));
    let file = canonical_bytes_of(&envelope).unwrap();
    let loaded = SignedAccess::load(&file, &authority.roots, NOW).unwrap();
    let verified = SignedAccess::verify(&envelope, &authority.roots, NOW).unwrap();
    assert_eq!(loaded.version(), 7);
    assert_eq!(loaded.deployment(), DEPLOYMENT);
    assert!(loaded.digest() == verified.digest());
}

/// `envelope` as the same JSON document with its first two members in
/// another order: it parses, it means the same, and it is not what the
/// canonical encoder writes.
fn reordered(envelope: &Envelope) -> Vec<u8> {
    let canonical = String::from_utf8(canonical_bytes_of(envelope).unwrap()).unwrap();
    let (head, rest) = canonical.split_once(",\"payloadType\":").unwrap();
    let (kind, tail) = rest.split_once(",\"signatures\":").unwrap();
    let payload = head.strip_prefix("{\"payload\":").unwrap();
    format!("{{\"payloadType\":{kind},\"payload\":{payload},\"signatures\":{tail}").into_bytes()
}

#[test]
fn a_signed_file_that_is_not_in_canonical_form_is_refused_as_a_file() {
    let authority = Authority::new();
    let envelope = authority.sign(&doc(1));
    let canonical = canonical_bytes_of(&envelope).unwrap();
    // The controls: the envelope verifies, and its canonical file loads. Only
    // the spelling below is wrong, so that is what refuses it.
    SignedAccess::verify(&envelope, &authority.roots, NOW).unwrap();
    SignedAccess::load(&canonical, &authority.roots, NOW).unwrap();

    let mut with_newline = canonical.clone();
    with_newline.push(b'\n');
    for file in [reordered(&envelope), with_newline] {
        // Prove the alternate spelling still parses as the same signed
        // envelope. A malformed fixture would also yield an Envelope error.
        assert_ne!(file, canonical);
        let parsed: Envelope =
            tatarus_canon::parse_as(&file, &tatarus_canon::Limits::DEFAULT).unwrap();
        assert!(parsed == envelope);
        assert!(matches!(
            SignedAccess::load(&file, &authority.roots, NOW),
            Err(AccessDocumentError::Envelope)
        ));
    }
}

#[test]
fn a_file_that_is_not_an_envelope_is_refused_as_a_file() {
    let authority = Authority::new();
    for bytes in [&b""[..], b"{}", b"[]", b"not json", b"null"] {
        assert!(
            matches!(
                SignedAccess::load(bytes, &authority.roots, NOW),
                Err(AccessDocumentError::Envelope)
            ),
            "{}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn a_file_past_the_size_limit_is_refused_before_it_is_read_as_a_document() {
    let authority = Authority::new();
    let signatures = authority.sign(&doc(1)).signatures;
    let shaped = |payload: usize| Envelope {
        payload_type: ACCESS_PAYLOAD_TYPE.to_owned(),
        payload: vec![b'x'; payload],
        signatures: signatures.clone(),
    };

    // The control: in canonical form and within the limit, the file is read
    // as an envelope and refused later, because its signature is not over
    // this payload.
    let small = canonical_bytes_of(&shaped(16)).unwrap();
    assert!(matches!(
        SignedAccess::load(&small, &authority.roots, NOW),
        Err(AccessDocumentError::Statement(StatementError::Dsse(_)))
    ));

    // The same shape past 512 KiB once encoded (`MAX_ACCESS_FILE_BYTES`) is
    // refused as a file, and nothing about it is verified.
    let large = canonical_bytes_of(&shaped(400 * 1024)).unwrap();
    assert!(large.len() > 512 * 1024);
    assert!(matches!(
        SignedAccess::load(&large, &authority.roots, NOW),
        Err(AccessDocumentError::Envelope)
    ));
}

#[test]
fn a_statement_of_another_kind_is_not_an_access_document() {
    let authority = Authority::new();
    // The administrator's signature on the same bytes as a reader policy
    // for the revocation journal is a signature on another pair.
    let payload = canonical_bytes_of(&doc(1)).unwrap();
    let as_readers = sign_statement(
        payload_type::REVOCATION_READERS,
        &payload,
        &[&authority.admin],
    )
    .unwrap();
    assert!(matches!(
        SignedAccess::verify(&as_readers, &authority.roots, NOW),
        Err(AccessDocumentError::Statement(StatementError::PayloadType))
    ));
    assert!(!payload_type::ALL.contains(&ACCESS_PAYLOAD_TYPE));
    for kind in StatementKind::ALL {
        assert_ne!(kind.payload_type(), ACCESS_PAYLOAD_TYPE);
    }
    assert_eq!(
        ACCESS_PAYLOAD_TYPE,
        "application/vnd.tatarusgate.wal-access.v1+json"
    );
}

#[test]
fn a_member_the_replica_does_not_know_is_refused() {
    #[derive(Serialize)]
    struct WithExtra {
        #[serde(flatten)]
        doc: Doc,
        superusers: Vec<SpiffeId>,
    }
    let authority = Authority::new();
    let extra = WithExtra {
        doc: doc(1),
        superusers: vec![auditor()],
    };
    assert!(matches!(
        authority.verify(&extra),
        Err(AccessDocumentError::Statement(StatementError::Payload(_)))
    ));
}

#[test]
fn a_document_that_grants_too_much_or_says_it_twice_is_refused() {
    let authority = Authority::new();
    let case = |change: &dyn Fn(&mut Doc)| {
        let mut document = doc(1);
        change(&mut document);
        authority.verify(&document).map(|_| ())
    };

    assert!(matches!(
        case(&|d| d.replicas.clear()),
        Err(AccessDocumentError::NoReplicas)
    ));
    assert!(matches!(
        case(&|d| d.replicas.push(replica(0))),
        Err(AccessDocumentError::Repeated)
    ));
    assert!(matches!(
        case(&|d| d.readers.push(auditor())),
        Err(AccessDocumentError::Repeated)
    ));
    assert!(matches!(
        case(&|d| d.resolvers.push(resolver())),
        Err(AccessDocumentError::Repeated)
    ));
    // One workload in two grants, and one kind twice in a grant.
    assert!(matches!(
        case(&|d| d.writers.push(Grant {
            workload: engine(),
            kinds: vec![StatementKind::MintRecord],
        })),
        Err(AccessDocumentError::Repeated)
    ));
    assert!(matches!(
        case(&|d| d.writers[0].kinds.push(StatementKind::DispatchIntent)),
        Err(AccessDocumentError::Repeated)
    ));
    assert!(matches!(
        case(&|d| d.writers[0].kinds.clear()),
        Err(AccessDocumentError::EmptyGrant)
    ));
    // A resolver that could also write outcomes could close its own calls.
    assert!(matches!(
        case(&|d| d.resolvers.push(engine())),
        Err(AccessDocumentError::ResolverAlsoWrites)
    ));
    // A replica admits statements. One that may also write them vouches for
    // itself.
    assert!(matches!(
        case(&|d| d.writers.push(Grant {
            workload: replica(2),
            kinds: vec![StatementKind::MintRecord],
        })),
        Err(AccessDocumentError::ReplicaAlsoWrites)
    ));
    assert!(matches!(
        case(&|d| d.resolvers.push(replica(0))),
        Err(AccessDocumentError::ReplicaAlsoWrites)
    ));
    // A workload of another trust domain, in each list.
    let foreign = SpiffeId::parse("spiffe://other.example/ns/x/sa/y").unwrap();
    for list in 0..4 {
        let foreign = foreign.clone();
        assert!(matches!(
            case(&move |d| match list {
                0 => d.replicas.push(foreign.clone()),
                1 => d.readers.push(foreign.clone()),
                2 => d.resolvers.push(foreign.clone()),
                _ => d.writers.push(Grant {
                    workload: foreign.clone(),
                    kinds: vec![StatementKind::MintRecord],
                }),
            }),
            Err(AccessDocumentError::ForeignTrustDomain)
        ));
    }
    // More readers than a person reviews.
    assert!(matches!(
        case(
            &|d| d.readers = (0..=tatarus_wal::access::MAX_ACCESS_ENTRIES)
                .map(|n| spiffe("readers", &format!("r{n}")))
                .collect()
        ),
        Err(AccessDocumentError::TooManyEntries)
    ));
}

#[test]
fn a_document_for_another_log_is_not_this_replicas() {
    let authority = Authority::new();
    let dir = TempDir::new().unwrap();
    let versions = guard(&dir);
    let signed = authority.verify(&doc(3)).unwrap();

    assert!(matches!(
        signed
            .clone()
            .accept_for("cluster-b", &replica(0), &versions),
        Err(AccessDocumentError::OtherDeployment)
    ));
    // A replica the document does not name, though it is a real workload of
    // the same domain.
    assert!(matches!(
        signed
            .clone()
            .accept_for(DEPLOYMENT, &replica(7), &versions),
        Err(AccessDocumentError::NotAReplica)
    ));
    assert!(matches!(
        signed.clone().accept_for(DEPLOYMENT, &engine(), &versions),
        Err(AccessDocumentError::NotAReplica)
    ));
    // A refusal for scope records nothing: version 1 is still acceptable.
    drop(versions);
    let observed = VersionGuard::observe(&dir.path().join("versions.json")).unwrap();
    authority
        .verify(&doc(1))
        .unwrap()
        .check_for(DEPLOYMENT, &replica(0), &observed)
        .unwrap();
}

#[test]
fn an_older_document_is_refused_after_a_newer_one_across_restarts() {
    let authority = Authority::new();
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("versions.json");

    {
        let versions = guard(&dir);
        authority
            .verify(&doc(5))
            .unwrap()
            .accept_for(DEPLOYMENT, &replica(0), &versions)
            .unwrap();
    }

    // A new process: the guard is opened again from its file.
    let versions = VersionGuard::open(&state).unwrap();
    // The document that was valid before the auditor was removed from it.
    assert!(matches!(
        authority
            .verify(&doc(4))
            .unwrap()
            .accept_for(DEPLOYMENT, &replica(0), &versions),
        Err(AccessDocumentError::Version(RollbackError::Rollback {
            presented: 4,
            highest: 5
        }))
    ));
    // Another document that claims the accepted version.
    let mut other = doc(5);
    other
        .readers
        .push(spiffe("tatarus-system", "second-auditor"));
    assert!(matches!(
        authority
            .verify(&other)
            .unwrap()
            .accept_for(DEPLOYMENT, &replica(0), &versions),
        Err(AccessDocumentError::Version(
            RollbackError::ConflictingDigest { version: 5 }
        ))
    ));
    // The same document again is a restart, and a higher one an update.
    authority
        .verify(&doc(5))
        .unwrap()
        .accept_for(DEPLOYMENT, &replica(0), &versions)
        .unwrap();
    authority
        .verify(&doc(6))
        .unwrap()
        .accept_for(DEPLOYMENT, &replica(0), &versions)
        .unwrap();
}

#[test]
fn a_check_records_nothing_and_answers_as_an_accept_would() {
    let authority = Authority::new();
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("versions.json");
    {
        let versions = guard(&dir);
        authority
            .verify(&doc(5))
            .unwrap()
            .accept_for(DEPLOYMENT, &replica(0), &versions)
            .unwrap();
    }

    let observed = VersionGuard::observe(&state).unwrap();
    let candidate = authority.verify(&doc(9)).unwrap();
    candidate
        .check_for(DEPLOYMENT, &replica(0), &observed)
        .unwrap();
    assert!(matches!(
        candidate.check_for(DEPLOYMENT, &replica(9), &observed),
        Err(AccessDocumentError::NotAReplica)
    ));
    assert!(matches!(
        authority
            .verify(&doc(4))
            .unwrap()
            .check_for(DEPLOYMENT, &replica(0), &observed),
        Err(AccessDocumentError::Version(RollbackError::Rollback { .. }))
    ));

    // The candidate was only checked: version 6 is still an advance, which it
    // would not be had the check recorded version 9.
    let versions = VersionGuard::open(&state).unwrap();
    authority
        .verify(&doc(6))
        .unwrap()
        .accept_for(DEPLOYMENT, &replica(0), &versions)
        .unwrap();
}

#[test]
fn roots_of_another_domain_do_not_vouch_for_this_ones_document() {
    let here = Authority::new();
    let there = Authority::in_domain(TrustDomain::parse("other.example").unwrap());
    // Signed by the other deployment's administrator: not a signer here.
    assert!(matches!(
        SignedAccess::verify(&there.sign(&doc(1)), &here.roots, NOW),
        Err(AccessDocumentError::Statement(_))
    ));
    // Verified against the other deployment's roots, this deployment's
    // workloads are foreign.
    assert!(matches!(
        there.verify(&doc(1)),
        Err(AccessDocumentError::ForeignTrustDomain)
    ));
}
