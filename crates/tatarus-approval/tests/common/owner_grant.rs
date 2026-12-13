//! Real two-reviewer Registry and owner WebAuthn ceremony for Engine tests.
#![allow(dead_code)]

#[path = "mod.rs"]
pub(crate) mod support;

use tatarus_approval::{AssertionResponse, OwnerGrantTicket, RelyingParty, VerifiedTaskGrant};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, GrantClause, KeyCustody, PersonId, ResourceUri, SpiffeId, Subject, TrustDomain,
    Txn, UnixMillis,
};
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, SigningKey, b64url_encode, sha256};
use tatarus_registry::{
    AgentEntry, ApproverEntry, Credential, CredentialId, Registry, RegistryFile, sign_registry,
};
use tatarus_trust::{Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard};

use support::{DAY, HOUR, ORIGIN, RP_ID, build_es256_assertion};

pub(crate) fn owner_grant(
    txn: &Txn,
    sub: &Subject,
    actor: &SpiffeId,
    now: UnixMillis,
    clauses: Vec<GrantClause>,
) -> VerifiedTaskGrant {
    owner_grant_with_registry(txn, sub, actor, now, clauses, |_| {}).0
}

pub(crate) fn owner_grant_with_registry(
    txn: &Txn,
    sub: &Subject,
    actor: &SpiffeId,
    now: UnixMillis,
    clauses: Vec<GrantClause>,
    edit: impl FnOnce(&mut RegistryFile),
) -> (VerifiedTaskGrant, Registry) {
    let domain = TrustDomain::parse(actor.trust_domain()).unwrap();
    let owner = PersonId::parse("person:owner").unwrap();
    let approver = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let credential_id = b64url_encode(&[0x11; 16]);
    let mut file = RegistryFile::new(1, domain.clone(), now)
        .with_agent(AgentEntry::new(
            BackendName::parse("grant-agent").unwrap(),
            actor.clone(),
            ResourceUri::parse("https://agents.eval.example/grant-agent").unwrap(),
            owner.clone(),
        ))
        .with_approver(ApproverEntry {
            person: owner.clone(),
            user: sub.as_user().cloned(),
            credentials: vec![Credential {
                credential_id: CredentialId::parse(&credential_id).unwrap(),
                public_key: approver.public_key(),
                rp_id: RP_ID.to_owned(),
                enrolled_at: now,
            }],
            revoked: false,
        });
    if let Subject::Service(root) = sub
        && root != actor
    {
        file.agents.push(AgentEntry::new(
            BackendName::parse("root-agent").unwrap(),
            root.clone(),
            ResourceUri::parse("https://agents.eval.example/root-agent").unwrap(),
            owner,
        ));
    }
    edit(&mut file);

    let first = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let second = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let reviewer = |name: &str, key: &SigningKey| TrustSigner {
        subject: PersonId::parse(name).unwrap(),
        key: key.public_key(),
        roles: [Role::RegistryReviewer].into_iter().collect(),
        not_after: now.plus(DAY),
    };
    let doc = TrustRootsDocument::new(
        domain,
        1,
        KeyCustody::Evaluation,
        vec![TrustRoot {
            class: RootKeyClass::Issuer,
            key: SigningKey::generate(SignatureAlgorithm::Es256)
                .unwrap()
                .public_key(),
            not_before: now.minus(DAY),
            not_after: now.plus(DAY),
        }],
        vec![
            reviewer("person:reviewer-a", &first),
            reviewer("person:reviewer-b", &second),
        ],
    );
    let bytes = doc.to_canonical_bytes().unwrap();
    let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();
    let envelope = sign_registry(&file, &[&first, &second]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let guard = VersionGuard::open(&dir.path().join("versions.json")).unwrap();
    let registry =
        Registry::load(&canonical_bytes_of(&envelope).unwrap(), &roots, &guard, now).unwrap();

    let ticket = OwnerGrantTicket::open(
        &registry,
        txn.clone(),
        sub.clone(),
        actor.clone(),
        now,
        now.plus(HOUR),
        clauses,
    )
    .unwrap();
    let (challenge, digest) = ticket.challenge();
    let rp = RelyingParty::new(ORIGIN, RP_ID).unwrap();
    let assertion = build_es256_assertion(&rp, &approver, &challenge, &digest, 5, 1);
    let response = AssertionResponse {
        credential_id: &credential_id,
        authenticator_data: &assertion.auth_data,
        client_data_json: &assertion.client_data_json,
        signature: &assertion.signature_der,
    };
    let (verified, count) = ticket.approve(&registry, &rp, &response, 0, now).unwrap();
    assert_eq!(count, 1);
    (verified, registry)
}
