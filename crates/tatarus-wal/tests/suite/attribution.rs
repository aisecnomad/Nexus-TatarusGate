//! Who wrote a record is part of the evidence: a reader keeps a statement
//! only from a workload that may write it, an operation's intent and the
//! outcome its writer records come from one instance, an `unknown` that
//! nobody resolved is reported, and a durability proof cannot be written by
//! hand. Resolutions have their own module, `resolution`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::limits::audit::INTENT_WITHOUT_OUTCOME_AFTER;
use tatarus_core::{KeyCustody, Outcome, Reason, UnixMillis};
use tatarus_trust::verify_node_chain;
use tatarus_wal::reconcile::VerifiedRecords;
use tatarus_wal::statement::Resolution;
use tatarus_wal::store::{StoreOpenReport, default_log_options};
use tatarus_wal::{
    Finding, FindingKind, ReceiptSummary, RecordError, Statement, StatementKind, StoreError,
    UnverifiedRecord, VerifiedRecord, WalAccess, WalRecord, WalStore, reconcile,
};
use tempfile::TempDir;

use crate::common::{
    HOUR, NOW, Node, Pki, approval_use, approved_mint, engine, high_impact_intent, intent, key_id,
    op, outcome, pod, resolution, resolver, revocation, revocation_service, sorted_and_refused,
    spiffe, token_service, writers,
};

fn open(dir: &Path) -> (WalStore, StoreOpenReport) {
    WalStore::open(dir, default_log_options()).unwrap()
}

/// What a reader reports for `records` at `now`, with a receipt for every
/// operation in `receipts`.
fn findings(records: Vec<VerifiedRecord>, receipts: &[u8], now: UnixMillis) -> Vec<Finding> {
    let (sorted, refused) = sorted_and_refused(records);
    reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &sorted.mints,
        &sorted.approval_uses,
        &ReceiptSummary::new(receipts.iter().copied().map(op)),
        &refused,
        now,
    )
}

fn kinds(findings: &[Finding]) -> Vec<FindingKind> {
    findings.iter().map(|f| f.kind).collect()
}

/// A node audit key for a pod of the Engine deployment.
fn engine_pod(pki: &Pki, n: u8) -> Node {
    pki.node_with(
        &engine(),
        Some(pod(n)),
        NOW.minus(HOUR),
        NOW.plus(HOUR.saturating_mul(9)),
    )
}

fn intent_of(pki: &Pki, node: &Node, n: u8) -> VerifiedRecord {
    pki.verified(node, &Statement::Intent(intent(&engine(), n, NOW)))
}

fn outcome_of(pki: &Pki, node: &Node, n: u8, result: Outcome) -> VerifiedRecord {
    pki.verified(
        node,
        &Statement::Outcome(outcome(&engine(), n, NOW, result)),
    )
}

/// What a status call by `node`, an Engine instance, found became of
/// operation `n`.
fn resolution_of(pki: &Pki, node: &Node, n: u8, result: Outcome, at: UnixMillis) -> VerifiedRecord {
    pki.verified(
        node,
        &Statement::Outcome(resolution(
            &engine(),
            n,
            at,
            result,
            Resolution::StatusLookup,
        )),
    )
}

// ---- A reader keeps a statement only from a workload that may write it ----

/// The call the forgeries are about: high-impact, approved and committed,
/// with no mint record and no approval use. Reconciliation reports both.
fn unapproved_commit(pki: &Pki, engine_node: &Node) -> Vec<VerifiedRecord> {
    vec![
        pki.verified(
            engine_node,
            &Statement::Intent(high_impact_intent(&engine(), 1, NOW)),
        ),
        pki.verified(
            engine_node,
            &Statement::Outcome(outcome(&engine(), 1, NOW, Outcome::Committed)),
        ),
    ]
}

#[test]
fn an_engine_key_cannot_supply_the_mint_and_the_approval_use_of_its_own_call() {
    let pki = Pki::new(KeyCustody::Hardware);
    let engine_node = pki.node(&engine());
    let honest = unapproved_commit(&pki, &engine_node);
    let before = findings(honest.clone(), &[1], NOW);
    assert_eq!(
        kinds(&before),
        vec![
            FindingKind::HighImpactWithoutMint,
            FindingKind::ApprovedWithoutApprovalUse,
        ]
    );

    // Both verify: the signatures are good and the key is certified. The
    // approval use names no writer, and the mint names the engine itself.
    let forged_use = pki.verified(
        &engine_node,
        &Statement::ApprovalUse(approval_use(1, NOW, key_id())),
    );
    let forged_mint = pki.verified(
        &engine_node,
        &Statement::Mint(approved_mint(&engine(), 9, 1, NOW)),
    );
    let mut records = honest;
    records.extend([forged_use.clone(), forged_mint.clone()]);
    let after = findings(records, &[1], NOW);

    // The two findings stand, and each forgery is reported by its digest.
    let mut expected = before;
    for forged in [&forged_use, &forged_mint] {
        expected.push(Finding {
            kind: FindingKind::UnverifiedRecord,
            operation_id: Some(op(1)),
            records: vec![forged.digest()],
        });
    }
    expected.sort();
    assert_eq!(after, expected);
}

#[test]
fn a_record_is_kept_only_from_a_workload_granted_its_kind() {
    let pki = Pki::new(KeyCustody::Hardware);
    let nodes = [
        pki.node(&engine()),
        pki.node(&token_service()),
        pki.node(&revocation_service()),
        pki.node(&resolver()),
        // Enrolled, and granted nothing.
        pki.node(&spiffe("tatarus-system", "ledger")),
    ];
    let access = writers();
    let mut granted = 0_usize;
    for node in &nodes {
        let subject = pki.signer(node).subject().clone();
        let statements = [
            Statement::Intent(intent(&subject, 1, NOW)),
            Statement::Outcome(outcome(&subject, 1, NOW, Outcome::Committed)),
            Statement::Outcome(resolution(
                &subject,
                1,
                NOW,
                Outcome::Committed,
                Resolution::Resend,
            )),
            Statement::Outcome(resolution(
                &subject,
                1,
                NOW,
                Outcome::Committed,
                Resolution::Person,
            )),
            Statement::Mint(approved_mint(&subject, 9, 1, NOW)),
            Statement::ApprovalUse(approval_use(1, NOW, key_id())),
            Statement::RevocationAccepted(revocation(NOW)),
        ];
        for statement in statements {
            let kind = statement.kind();
            let record = pki.verified(node, &statement);
            let (sorted, refused) = VerifiedRecords::from_verified([record.clone()], &access);
            let kept = sorted.intents.len()
                + sorted.outcomes.len()
                + sorted.mints.len()
                + sorted.approval_uses.len()
                + sorted.revocations.len();
            granted += usize::from(access.may_write(&subject, &statement));
            if access.may_write(&subject, &statement) {
                assert_eq!((kept, refused.len()), (1, 0), "{subject} {kind}");
            } else {
                assert_eq!(kept, 0, "{subject} {kind}");
                assert_eq!(refused.len(), 1, "{subject} {kind}");
                assert_eq!(refused[0].digest(), record.digest());
                assert_eq!(refused[0].kind(), kind);
                assert_eq!(refused[0].error(), &RecordError::WriterNotGranted);
            }
        }
    }
    // The Engine's three, the Token Service's two, the Revocation service's
    // one and the resolver's one: seven of the thirty-five, so that a grant
    // that widened would fail here and not pass with the loop.
    assert_eq!(granted, 7);
}

#[test]
fn nobody_is_a_writer_until_a_grant_says_so() {
    let pki = Pki::new(KeyCustody::Hardware);
    let engine_node = pki.node(&engine());
    let record = intent_of(&pki, &engine_node, 1);
    let (sorted, refused) = VerifiedRecords::from_verified([record], &WalAccess::new());
    assert!(sorted.intents.is_empty());
    assert_eq!(refused.len(), 1);
    // A grant to read is not a grant to write.
    let readers = WalAccess::new().allow_reader(engine());
    let record = intent_of(&pki, &engine_node, 1);
    let (sorted, refused) = VerifiedRecords::from_verified([record], &readers);
    assert!(sorted.intents.is_empty());
    assert_eq!(refused.len(), 1);
}

#[test]
fn a_writer_with_no_grant_is_answered_as_a_caller_with_none() {
    // The reason a reader's refusal maps to is the one a replica gives a
    // caller that has no grant for the kind.
    assert_eq!(
        RecordError::WriterNotGranted.reason(),
        Reason::RouteForbidden
    );
}

#[test]
fn a_forged_revocation_acceptance_is_not_attested() {
    let pki = Pki::new(KeyCustody::Hardware);
    let engine_node = pki.node(&engine());
    let revocations = pki.node(&revocation_service());
    let forged = pki.verified(
        &engine_node,
        &Statement::RevocationAccepted(revocation(NOW)),
    );
    let honest = pki.verified(
        &revocations,
        &Statement::RevocationAccepted(revocation(NOW)),
    );
    let (sorted, refused) = sorted_and_refused([forged.clone(), honest.clone()]);
    assert_eq!(sorted.revocations.len(), 1);
    assert_eq!(sorted.revocations[0].digest(), honest.digest());
    assert_eq!(
        sorted.revocations[0].writer().workload(),
        &revocation_service()
    );
    assert_eq!(
        refused
            .iter()
            .map(UnverifiedRecord::digest)
            .collect::<Vec<_>>(),
        vec![forged.digest()]
    );
    assert_eq!(refused[0].kind(), StatementKind::RevocationAccepted);
}

// ---- An intent and its outcome come from one instance --------------------

#[tokio::test]
async fn another_pod_of_the_deployment_cannot_record_the_outcome_of_an_operation() {
    let pki = Pki::new(KeyCustody::Hardware);
    let (pod_a, pod_b) = (engine_pod(&pki, 1), engine_pod(&pki, 2));
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);

    store.append(&intent_of(&pki, &pod_a, 1)).await.unwrap();
    // Pod B has the same SPIFFE ID and names it, so the record verifies.
    let stolen = outcome_of(&pki, &pod_b, 1, Outcome::NotSent);
    assert!(matches!(
        store.append(&stolen).await.unwrap_err(),
        StoreError::OtherWriter {
            kind: StatementKind::DispatchOutcome
        }
    ));
    assert_eq!(store.conflicts_refused(), 1);
    assert_eq!(store.position_of(&stolen.digest()), None);

    // The refusal did not take the claim: pod A's outcome is stored.
    let committed = outcome_of(&pki, &pod_a, 1, Outcome::Committed);
    assert!(!store.append(&committed).await.unwrap().duplicate);

    // The rule is rebuilt from the log.
    drop(store);
    let (reopened, report) = open(&path);
    assert_eq!(report.conflicting_entries, 0);
    // The stolen outcome now contradicts the one that is held. A statement
    // with a key of its own, which nothing held contradicts, is still
    // refused for its writer.
    assert!(matches!(
        reopened.append(&stolen).await.unwrap_err(),
        StoreError::Conflict { .. }
    ));
    let looked_up = resolution_of(&pki, &pod_b, 1, Outcome::Committed, NOW);
    assert!(matches!(
        reopened.append(&looked_up).await.unwrap_err(),
        StoreError::OtherWriter {
            kind: StatementKind::DispatchOutcome
        }
    ));
}

#[tokio::test]
async fn the_writer_of_an_intent_is_known_after_a_restart() {
    let pki = Pki::new(KeyCustody::Hardware);
    let (pod_a, pod_b) = (engine_pod(&pki, 1), engine_pod(&pki, 2));
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);
    store.append(&intent_of(&pki, &pod_a, 1)).await.unwrap();
    drop(store);

    let (reopened, _) = open(&path);
    assert!(matches!(
        reopened
            .append(&outcome_of(&pki, &pod_b, 1, Outcome::NotSent))
            .await
            .unwrap_err(),
        StoreError::OtherWriter { .. }
    ));
    let committed = outcome_of(&pki, &pod_a, 1, Outcome::Committed);
    assert!(!reopened.append(&committed).await.unwrap().duplicate);
}

#[tokio::test]
async fn a_record_is_stored_only_with_the_chain_of_the_key_that_verified_it() {
    let pki = Pki::new(KeyCustody::Hardware);
    let (pod_a, pod_b) = (engine_pod(&pki, 1), engine_pod(&pki, 2));
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);

    // Pod A signs an intent. It is verified under pod A's key while it
    // carries pod B's chain: the signature is good, and the chain that
    // would go to disk, which is all a restart has to say who wrote the
    // record, names another pod.
    let key = verify_node_chain(&pod_a.chain, &pki.roots, NOW).unwrap();
    let signed = WalRecord::sign(
        &Statement::Intent(intent(&engine(), 1, NOW)),
        pod_a.key.as_ref(),
    )
    .unwrap();
    let mislabelled = signed
        .with_chain(Arc::new(pod_b.chain.clone()))
        .verify(&key)
        .unwrap();
    let own = intent_of(&pki, &pod_a, 1);
    assert_eq!(mislabelled.digest(), own.digest());
    assert_eq!(mislabelled.writer(), own.writer());
    let error = store.append(&mislabelled).await.unwrap_err();
    assert!(matches!(error, StoreError::ChainOfAnotherWriter));
    assert_eq!(error.reason(), Reason::MalformedRequest);
    assert_eq!(store.last_position(), 0);

    // With the chain of its own key it is stored, and after a restart pod A
    // is its writer and pod B is not.
    assert!(!store.append(&own).await.unwrap().duplicate);
    drop(store);
    let (reopened, report) = open(&path);
    assert_eq!(report.conflicting_entries, 0);
    assert!(matches!(
        reopened
            .append(&outcome_of(&pki, &pod_b, 1, Outcome::NotSent))
            .await
            .unwrap_err(),
        StoreError::OtherWriter { .. }
    ));
    let committed = outcome_of(&pki, &pod_a, 1, Outcome::Committed);
    assert!(!reopened.append(&committed).await.unwrap().duplicate);
}

#[test]
fn a_record_verified_with_a_chain_carries_that_chain_and_no_other() {
    let pki = Pki::new(KeyCustody::Hardware);
    let (pod_a, pod_b) = (engine_pod(&pki, 1), engine_pod(&pki, 2));
    let signed = WalRecord::sign(
        &Statement::Intent(intent(&engine(), 1, NOW)),
        pod_a.key.as_ref(),
    )
    .unwrap();
    // The record arrives with no chain, or with another pod's.
    for arrived in [
        signed.clone(),
        signed.with_chain(Arc::new(pod_b.chain.clone())),
    ] {
        let verified = arrived
            .verify_with_chain(&pod_a.chain, &pki.roots, NOW)
            .unwrap();
        assert_eq!(
            verified.record().chain().map(|chain| chain.as_ref()),
            Some(&pod_a.chain)
        );
    }
}

#[tokio::test]
async fn an_outcome_held_first_refuses_the_intent_of_another_instance() {
    let pki = Pki::new(KeyCustody::Hardware);
    let (pod_a, pod_b) = (engine_pod(&pki, 1), engine_pod(&pki, 2));
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);

    // Pod B gets in before the intent reaches this replica.
    store
        .append(&outcome_of(&pki, &pod_b, 1, Outcome::NotSent))
        .await
        .unwrap();
    let intent = intent_of(&pki, &pod_a, 1);
    assert!(matches!(
        store.append(&intent).await.unwrap_err(),
        StoreError::OtherWriter {
            kind: StatementKind::DispatchIntent
        }
    ));
    // No record, no action: the replica does not acknowledge the intent, so
    // it does not count towards the quorum the call needs before it runs.
    assert_eq!(store.position_of(&intent.digest()), None);
    // An intent from the instance that wrote the outcome is the other order
    // of an honest pair, and is stored.
    store.append(&intent_of(&pki, &pod_b, 1)).await.unwrap();

    drop(store);
    let (reopened, _) = open(&path);
    // Pod A's intent now contradicts the one that is held. A statement of
    // pod A's with a key of its own is still refused for its writer.
    assert!(matches!(
        reopened.append(&intent).await.unwrap_err(),
        StoreError::Conflict { .. }
    ));
    let looked_up = resolution_of(&pki, &pod_a, 1, Outcome::Committed, NOW);
    assert!(matches!(
        reopened.append(&looked_up).await.unwrap_err(),
        StoreError::OtherWriter {
            kind: StatementKind::DispatchOutcome
        }
    ));
}

#[tokio::test]
async fn a_pod_that_replaced_its_key_still_records_its_own_outcome() {
    let pki = Pki::new(KeyCustody::Hardware);
    let before = engine_pod(&pki, 1);
    // The same pod, enrolled again with a new key.
    let after = engine_pod(&pki, 1);
    assert_ne!(before.key.public_key(), after.key.public_key());
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));

    store.append(&intent_of(&pki, &before, 1)).await.unwrap();
    let committed = outcome_of(&pki, &after, 1, Outcome::Committed);
    assert!(!store.append(&committed).await.unwrap().duplicate);

    let records = vec![intent_of(&pki, &before, 1), committed];
    assert!(findings(records, &[1], NOW).is_empty());
}

#[tokio::test]
async fn where_no_pod_is_certified_the_key_is_the_instance() {
    let pki = Pki::new(KeyCustody::Hardware);
    let (first, second) = (pki.node(&engine()), pki.node(&engine()));
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));

    store.append(&intent_of(&pki, &first, 1)).await.unwrap();
    assert!(matches!(
        store
            .append(&outcome_of(&pki, &second, 1, Outcome::NotSent))
            .await
            .unwrap_err(),
        StoreError::OtherWriter { .. }
    ));
    // A certificate that names a pod and one that does not are not the same
    // instance either, whatever the pod.
    assert!(matches!(
        store
            .append(&outcome_of(&pki, &engine_pod(&pki, 1), 1, Outcome::NotSent))
            .await
            .unwrap_err(),
        StoreError::OtherWriter { .. }
    ));
    let own = outcome_of(&pki, &first, 1, Outcome::Committed);
    assert!(!store.append(&own).await.unwrap().duplicate);
}

#[tokio::test]
async fn task_grant_locks_operation_to_its_writer() {
    use tatarus_core::{
        GrantIssuer, GrantProof, PersonId, SignedTaskGrant, Subject, TaskGrant, TicketId, Txn,
    };
    use tatarus_crypto::sha256;
    use tatarus_wal::statement::GrantRecord;

    let pki = Pki::new(KeyCustody::Hardware);
    let pod_a = engine_pod(&pki, 1);
    let pod_b = engine_pod(&pki, 2);
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));

    let grant = pki.verified(
        &pod_a,
        &Statement::TaskGrant(Box::new(GrantRecord {
            operation_id: op(1),
            node: engine(),
            time: NOW,
            grant: SignedTaskGrant {
                subject: TaskGrant {
                    txn: Txn::from_random([0x11; 16]),
                    sub: Subject::Service(engine()),
                    actor: engine(),
                    registry_digest: sha256(b"registry"),
                    issuer: GrantIssuer::Owner(PersonId::parse("person:alice").unwrap()),
                    issued_at: NOW,
                    expires_at: NOW.plus(HOUR),
                    nonce: TicketId::from_random([0x22; 16]),
                    clauses: Vec::new(),
                },
                proof: GrantProof::Owner {
                    challenge_id: [0x33; 32],
                    credential_id: "cred-1".to_owned(),
                    authenticator_data: vec![1; 37],
                    client_data_json: b"{}".to_vec(),
                    signature: vec![2; 64],
                },
            },
        })),
    );
    assert!(!store.append(&grant).await.unwrap().duplicate);

    // Another engine pod cannot attach an intent or outcome to the operation
    // whose TaskGrant was already recorded by pod_a.
    assert!(matches!(
        store.append(&intent_of(&pki, &pod_b, 1)).await.unwrap_err(),
        StoreError::OtherWriter { .. }
    ));
    assert!(matches!(
        store
            .append(&outcome_of(&pki, &pod_b, 1, Outcome::Committed))
            .await
            .unwrap_err(),
        StoreError::OtherWriter { .. }
    ));

    // The owning pod can append its intent and outcome normally.
    assert!(
        !store
            .append(&intent_of(&pki, &pod_a, 1))
            .await
            .unwrap()
            .duplicate
    );
    assert!(
        !store
            .append(&outcome_of(&pki, &pod_a, 1, Outcome::Committed))
            .await
            .unwrap()
            .duplicate
    );
}

#[tokio::test]
async fn a_persons_decision_is_not_held_to_the_instance_that_dispatched() {
    let pki = Pki::new(KeyCustody::Hardware);
    let pod_a = engine_pod(&pki, 1);
    let console = pki.node(&resolver());
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));

    let intent = intent_of(&pki, &pod_a, 1);
    let unknown = outcome_of(&pki, &pod_a, 1, Outcome::Unknown);
    store.append(&intent).await.unwrap();
    store.append(&unknown).await.unwrap();
    // The pod that dispatched is gone, and a person decides.
    let decided = pki.verified(
        &console,
        &Statement::Outcome(resolution(
            &resolver(),
            1,
            NOW,
            Outcome::Committed,
            Resolution::Person,
        )),
    );
    assert!(!store.append(&decided).await.unwrap().duplicate);

    let report = findings(vec![intent, unknown, decided], &[1], NOW.plus(HOUR));
    assert!(report.is_empty(), "{report:?}");
}

#[test]
fn an_outcome_signed_by_another_pod_is_reported() {
    let pki = Pki::new(KeyCustody::Hardware);
    let (pod_a, pod_b) = (engine_pod(&pki, 1), engine_pod(&pki, 2));
    let intent = intent_of(&pki, &pod_a, 1);
    let stolen = outcome_of(&pki, &pod_b, 1, Outcome::NotSent);
    // What a reader sees when one replica took pod B's outcome first.
    let report = findings(vec![intent.clone(), stolen.clone()], &[], NOW);
    let mut records = vec![intent.digest(), stolen.digest()];
    records.sort();
    assert_eq!(
        report,
        vec![Finding {
            kind: FindingKind::OutcomeNodeDisagreement,
            operation_id: Some(op(1)),
            records,
        }]
    );

    // The honest pair is silent.
    let own = outcome_of(&pki, &pod_a, 1, Outcome::NotSent);
    assert!(findings(vec![intent, own], &[], NOW).is_empty());
}

#[test]
fn the_writer_of_a_record_is_the_pod_its_key_is_certified_for() {
    let pki = Pki::new(KeyCustody::Hardware);
    let with_pod = intent_of(&pki, &engine_pod(&pki, 7), 1);
    assert_eq!(with_pod.writer().workload(), &engine());
    assert_eq!(with_pod.writer().pod_uid(), Some(&pod(7)));
    assert_eq!(with_pod.subject(), &engine());

    let without = intent_of(&pki, &pki.node(&engine()), 1);
    assert_eq!(without.writer().pod_uid(), None);
    assert_ne!(with_pod.writer(), without.writer());
}

// ---- An unknown that nobody resolved -------------------------------------

#[test]
fn an_unknown_outcome_that_is_not_resolved_is_reported_after_five_minutes() {
    let pki = Pki::new(KeyCustody::Hardware);
    let node = pki.node(&engine());
    let intent = intent_of(&pki, &node, 1);
    let unknown = outcome_of(&pki, &node, 1, Outcome::Unknown);
    let due = NOW.plus(INTENT_WITHOUT_OUTCOME_AFTER);
    let records = vec![intent, unknown.clone()];

    let just_before = due.minus(Duration::from_millis(1));
    assert!(findings(records.clone(), &[], just_before).is_empty());
    assert_eq!(
        findings(records.clone(), &[], due),
        vec![Finding {
            kind: FindingKind::UnresolvedOutcome,
            operation_id: Some(op(1)),
            records: vec![unknown.digest()],
        }]
    );
    // It stays reported for as long as it stays unresolved.
    let much_later = due.plus(HOUR.saturating_mul(24));
    assert_eq!(
        kinds(&findings(records, &[], much_later)),
        vec![FindingKind::UnresolvedOutcome]
    );
}

#[test]
fn a_resolution_closes_an_unknown_and_one_that_says_unknown_does_not() {
    let pki = Pki::new(KeyCustody::Hardware);
    let node = pki.node(&engine());
    let intent = intent_of(&pki, &node, 1);
    let unknown = outcome_of(&pki, &node, 1, Outcome::Unknown);
    let late = NOW.plus(HOUR);

    for result in [Outcome::Committed, Outcome::Rejected, Outcome::NotSent] {
        let resolved = resolution_of(&pki, &node, 1, result, NOW.plus(Duration::from_secs(90)));
        let report = findings(vec![intent.clone(), unknown.clone(), resolved], &[1], late);
        assert!(
            !kinds(&report).contains(&FindingKind::UnresolvedOutcome),
            "{result:?}: {report:?}"
        );
    }

    // A status lookup that found nothing leaves the call as it was. The
    // finding names both records and counts from the first.
    let still = resolution_of(&pki, &node, 1, Outcome::Unknown, late);
    let report = findings(vec![intent, unknown.clone(), still.clone()], &[], late);
    let mut records = vec![unknown.digest(), still.digest()];
    records.sort();
    assert_eq!(
        report,
        vec![Finding {
            kind: FindingKind::UnresolvedOutcome,
            operation_id: Some(op(1)),
            records,
        }]
    );
}

#[test]
fn an_outcome_that_is_not_unknown_is_never_unresolved() {
    let pki = Pki::new(KeyCustody::Hardware);
    let node = pki.node(&engine());
    let late = NOW.plus(HOUR.saturating_mul(24));
    for result in [Outcome::Committed, Outcome::Rejected, Outcome::NotSent] {
        let records = vec![
            intent_of(&pki, &node, 1),
            outcome_of(&pki, &node, 1, result),
        ];
        let report = findings(records, &[1], late);
        assert!(report.is_empty(), "{result:?}: {report:?}");
    }
    assert_eq!(FindingKind::UnresolvedOutcome.close_as(), None);
}
