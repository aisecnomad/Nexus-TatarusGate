//! Signed task-grant authority (ADR 0030).
#![cfg(test)]

#[path = "common/owner_grant.rs"]
mod owner_grant;

use tatarus_approval::{
    AssertionResponse, GrantError, OwnerGrantTicket, RelyingParty, VerifiedTaskGrant,
    issue_workflow_grant, record_attestation_bytes,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    ActionClass, BackendName, FieldOrigin, GrantBound, GrantClause, GrantIssuer, GrantProof,
    GrantSelector, GrantSource, OperationId, PersonId, SignedTaskGrant, SpiffeId, Subject,
    TaskGrant, TicketId, ToolName, Txn, UserHandle,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_encode, sha256};
use tatarus_registry::{GrantWarning, WorkflowEntry, WorkflowInput, lint_task_grant};

use tatarus_wal::statement::{GrantRecord, Statement, StatementKind};

use owner_grant::support::{DAY, HOUR, ORIGIN, RP_ID, T0, TestWorld, build_es256_assertion};

fn actor() -> SpiffeId {
    SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap()
}

fn destination() -> GrantClause {
    GrantClause {
        selector: GrantSelector::Tool {
            backend: BackendName::parse("ledger").unwrap(),
            tool: ToolName::parse("transfer_funds").unwrap(),
        },
        argument: "destination".to_owned(),
        bound: GrantBound::Equals(r#""original-account""#.to_owned()),
    }
}

fn wal_roundtrip(grant: &VerifiedTaskGrant) -> SignedTaskGrant {
    let evidence = GrantRecord {
        operation_id: OperationId::from_random([3; 16]),
        node: SpiffeId::parse("spiffe://eval.example/ns/system/sa/pep").unwrap(),
        time: T0,
        grant: grant.record().clone(),
    };
    assert_eq!(evidence.subject_digest(), Some(grant.digest()));
    let bytes = Statement::TaskGrant(Box::new(evidence))
        .canonical_payload()
        .unwrap();
    let Statement::TaskGrant(record) = Statement::parse(StatementKind::TaskGrant, &bytes).unwrap()
    else {
        panic!("unexpected WAL statement");
    };
    record.grant
}

#[test]
fn only_the_tree_owner_can_issue_and_the_record_pins_every_clause() {
    let rp = RelyingParty::new(ORIGIN, RP_ID).unwrap();
    let txn = Txn::from_random([1; 16]);
    for sub in [
        Subject::User(UserHandle::from_bytes([4; 8])),
        Subject::Service(actor()),
    ] {
        let (grant, registry) = owner_grant::owner_grant_with_registry(
            &txn,
            &sub,
            &actor(),
            T0,
            vec![destination()],
            |_| {},
        );
        assert!(grant.applies_to(&txn, &sub, &actor(), T0));
        assert!(!grant.applies_to(&Txn::from_random([2; 16]), &sub, &actor(), T0));
        assert!(!grant.applies_to(&txn, &sub, &actor(), T0.plus(HOUR)));
        assert!(!grant.applies_to(&txn, &sub, &actor(), T0.minus(HOUR)));
        assert_eq!(grant.registry_digest(), *registry.digest());
        let mut record = wal_roundtrip(&grant);
        let verified = VerifiedTaskGrant::verify(record.clone(), &registry, &rp, T0).unwrap();
        assert_eq!(verified.digest(), grant.digest());
        assert_eq!(verified.clauses(), [destination()]);
        assert_eq!(
            verified.digest(),
            sha256(&canonical_bytes_of(verified.subject()).unwrap())
        );
        record.subject.clauses[0].bound = GrantBound::Unbounded;
        assert_eq!(
            lint_task_grant(&record.subject),
            [GrantWarning::Unbounded(0)]
        );
        assert_eq!(
            VerifiedTaskGrant::verify(record, &registry, &rp, T0).unwrap_err(),
            GrantError::Proof
        );
    }
}

#[test]
fn a_group_approver_cannot_grant_a_different_users_task() {
    let world = TestWorld::new();
    let ticket = OwnerGrantTicket::open(
        &world.registry,
        Txn::from_random([1; 16]),
        Subject::User(world.requester_user.clone()),
        actor(),
        T0,
        T0.plus(HOUR),
        vec![destination()],
    )
    .unwrap();
    assert!(
        ticket.proposed_clauses().unwrap()[0]
            .as_str()
            .contains("Proposed by agent")
    );
    let (challenge, digest) = ticket.challenge();
    let other = build_es256_assertion(
        &world.rp,
        &world.keys.alice_primary,
        &challenge,
        &digest,
        5,
        1,
    );
    let response = AssertionResponse {
        credential_id: &b64url_encode(&[0x02; 16]),
        authenticator_data: &other.auth_data,
        client_data_json: &other.client_data_json,
        signature: &other.signature_der,
    };
    assert_eq!(
        ticket
            .approve(&world.registry, &world.rp, &response, 0, T0)
            .unwrap_err(),
        GrantError::Issuer
    );
}

#[test]
fn a_task_grant_may_last_seven_days_but_no_longer() {
    let world = TestWorld::new();
    let propose = |expires_at| {
        OwnerGrantTicket::open(
            &world.registry,
            Txn::from_random([1; 16]),
            Subject::User(world.requester_user.clone()),
            actor(),
            T0,
            expires_at,
            vec![destination()],
        )
    };
    let deadline = T0.plus(DAY.saturating_mul(7));
    assert!(matches!(propose(T0), Err(GrantError::Time)));
    assert!(propose(deadline).is_ok());
    assert!(matches!(
        propose(deadline.plus(std::time::Duration::from_millis(1))),
        Err(GrantError::Time)
    ));
}

#[test]
fn no_ambiguous_or_hidden_owner_proposals() {
    let world = TestWorld::new();
    let propose = |clauses| {
        OwnerGrantTicket::open(
            &world.registry,
            Txn::from_random([1; 16]),
            Subject::User(world.requester_user.clone()),
            actor(),
            T0,
            T0.plus(HOUR),
            clauses,
        )
    };
    let empty = propose(Vec::new()).unwrap();
    assert_eq!(lint_task_grant(empty.subject()), [GrantWarning::Empty]);
    for bound in [
        GrantBound::Equals("1.0".to_owned()),
        GrantBound::Equals("\"a\u{202e}b\"".to_owned()),
        GrantBound::OneOf(Vec::new()),
        GrantBound::MaxMinorUnits {
            max: 5000,
            window_ms: 0,
        },
    ] {
        assert!(matches!(
            propose(vec![GrantClause {
                bound,
                ..destination()
            }]),
            Err(GrantError::Subject)
        ));
    }
}

#[test]
fn workflow_requires_an_independent_record_signature_and_exact_reviewed_mapping() {
    let world = TestWorld::new();
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let source = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let workflow = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/workflow").unwrap();
    let registry = world.registry_with(|file| {
        file.workflows.push(WorkflowEntry {
            spiffe_id: workflow.clone(),
            public_key: key.public_key(),
            provenance_key: source.public_key(),
            review_digest: sha256(b"review of workflow and source fields"),
            authors: vec![PersonId::parse("person:workflow-author").unwrap()],
            may_issue_task_grants: vec![WorkflowInput {
                backend: BackendName::parse("ledger").unwrap(),
                tool: ToolName::parse("transfer_funds").unwrap(),
                argument: "destination".to_owned(),
                field: "original_account".to_owned(),
                origin: FieldOrigin::SystemOfRecord,
            }],
        })
    });
    let subject = TaskGrant {
        txn: Txn::from_random([1; 16]),
        sub: Subject::User(world.requester_user.clone()),
        actor: actor(),
        registry_digest: *registry.digest(),
        issuer: GrantIssuer::Workflow {
            workflow,
            record: sha256(b"order-184"),
            sources: vec![GrantSource {
                field: "original_account".to_owned(),
                origin: FieldOrigin::SystemOfRecord,
            }],
        },
        issued_at: T0,
        expires_at: T0.plus(HOUR),
        nonce: TicketId::from_random([3; 16]),
        clauses: vec![destination()],
    };
    let attest = |subject: &TaskGrant, key: &SigningKey| {
        key.sign(&record_attestation_bytes(subject).unwrap())
            .unwrap()
    };
    let issue = |subject: &TaskGrant, signer: &SigningKey| {
        issue_workflow_grant(
            subject.clone(),
            attest(subject, signer),
            &key,
            &registry,
            T0,
        )
    };
    let record = issue(&subject, &source).unwrap();
    let grant = VerifiedTaskGrant::verify_workflow(record.clone(), &registry, T0).unwrap();
    assert_eq!(grant.subject(), &subject);
    assert_eq!(wal_roundtrip(&grant), record);
    assert_eq!(
        VerifiedTaskGrant::verify_workflow(record.clone(), &registry, T0.plus(HOUR)).unwrap_err(),
        GrantError::Time
    );
    assert_eq!(
        VerifiedTaskGrant::verify_workflow(record.clone(), &world.registry, T0).unwrap_err(),
        GrantError::Registry
    );
    assert_eq!(issue(&subject, &key).unwrap_err(), GrantError::Provenance);

    let mut tampered = record.clone();
    tampered.subject.clauses[0].bound = GrantBound::Equals(r#""another-account""#.to_owned());
    assert_eq!(
        VerifiedTaskGrant::verify_workflow(tampered, &registry, T0).unwrap_err(),
        GrantError::Provenance
    );
    let mut forged = record;
    if let GrantProof::Workflow { signature, .. } = &mut forged.proof {
        signature.clear();
    }
    assert_eq!(
        VerifiedTaskGrant::verify_workflow(forged, &registry, T0).unwrap_err(),
        GrantError::Proof
    );

    for change in [
        |s: &mut TaskGrant| s.clauses[0].argument = "other".to_owned(),
        |s: &mut TaskGrant| s.clauses[0].bound = GrantBound::Unbounded,
        |s: &mut TaskGrant| {
            s.clauses[0].selector = GrantSelector::Class(ActionClass::FinancialTransaction)
        },
        |s: &mut TaskGrant| {
            if let GrantIssuer::Workflow { sources, .. } = &mut s.issuer {
                sources[0].field = "comment".to_owned();
            }
        },
        |s: &mut TaskGrant| {
            if let GrantIssuer::Workflow { sources, .. } = &mut s.issuer {
                sources[0].origin = FieldOrigin::Person;
            }
        },
    ] {
        let mut changed = subject.clone();
        change(&mut changed);
        assert_eq!(
            issue(&changed, &source).unwrap_err(),
            GrantError::Provenance
        );
    }
}
