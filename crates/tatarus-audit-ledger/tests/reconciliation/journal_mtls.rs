//! Each observation comes from three fresh disk-backed loopback replica servers.
//! Vary their independently provisioned contents to model restoration of stale disks.

use super::{make_intent, make_mint, wal_writers};
use crate::common::{AuditTestWorld, DOMAIN, T0, default_pod_uid, sample_receipt_body, spiffe};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tatarus_audit_ledger::chain::journal::{AuditStorageError, DurableAuditLedger, JournalConfig};
use tatarus_audit_ledger::{NodeInstanceId, ReplicaLimits, SignedReceipt};
use tatarus_core::{Jti, ManualClock, Namespace, OperationId, Outcome, SpiffeId, TrustDomain, Txn};
use tatarus_crypto::Secret;
use tatarus_devpki::DevCa;
use tatarus_net::{
    Address, Client, IdentitySource, ServerLimits, ServerTlsPolicy, WorkloadIdentity,
};
use tatarus_wal::{
    MtlsTransport, ReplicaConfig, ReplicaSpec, ReplicaUnion, Replication, UnionReader, WalAccess,
    WalRecord, WalStore,
    statement::{DispatchOutcome, Statement},
    store::default_log_options,
};
use tempfile::TempDir;
use tokio::{net::TcpListener, sync::oneshot, time::Instant};

const REPLICAS: [&str; 3] = ["wal-1", "wal-2", "wal-3"];

async fn scan(
    world: &AuditTestWorld,
    grants: &WalAccess,
    disks: [&[WalRecord]; 3],
) -> ReplicaUnion {
    let domain = TrustDomain::parse(DOMAIN).unwrap();
    let ca = DevCa::generate(&domain).unwrap();
    let clock = Arc::new(ManualClock::new(T0));
    let source = |id: &SpiffeId| {
        let issued = ca
            .issue_workload(id, None, Duration::from_secs(3600), T0)
            .unwrap();
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(identity, clock.clone())
    };
    let dir = TempDir::new().unwrap();
    let mut specs = Vec::new();
    let mut tasks = Vec::new();
    for (name, records) in REPLICAS.into_iter().zip(disks) {
        let id = spiffe(name);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        specs.push(ReplicaSpec {
            address: Address::from(listener.local_addr().unwrap()),
            identity: id.clone(),
        });
        let (store, opened) =
            WalStore::open(&dir.path().join(name), default_log_options()).unwrap();
        for raw in records {
            let verified = raw
                .verify_with_chain(raw.chain().unwrap(), &world.roots, T0)
                .unwrap();
            store.append(&verified).await.unwrap();
        }
        let tls = tatarus_net::server_config(
            source(&id),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain.clone()]),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let config = ReplicaConfig {
            identity: id,
            access: grants.clone().allow_reader(world.ledger_id.clone()),
            roots: Arc::new(world.roots.clone()),
            clock: clock.clone(),
            limits: ServerLimits {
                shutdown_grace: Duration::from_millis(200),
                ..ReplicaConfig::default_limits()
            },
            access_version: 1,
            access_digest: tatarus_core::Sha256Digest::from_bytes([9; 32]),
            access_not_before: None,
            access_not_after: None,
            publication: None,
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(tatarus_wal::serve(
            listener,
            tls,
            store,
            opened,
            config,
            async move {
                stopped.await.ok();
            },
        ));
        tasks.push((stop, task));
    }
    let transport = MtlsTransport::new(Client::new(source(&world.ledger_id)));
    let patience = Duration::from_secs(15);
    let union = UnionReader::new(
        Replication::quorum(specs, 2).unwrap(),
        &world.roots,
        grants,
        100,
    )
    .read(
        &transport,
        T0,
        Instant::now().checked_add(patience).unwrap(),
    )
    .await
    .unwrap();
    for (stop, task) in tasks {
        stop.send(()).unwrap();
        tokio::time::timeout(patience, task).await.unwrap().unwrap();
    }
    union
}

#[tokio::test]
async fn mtls_union_survives_audit_restart_and_rejects_stale_or_replaced_wal_history() {
    let world = AuditTestWorld::new();
    let (gw, gw_key, enrolled) = world.enrol_node("gateway", T0);
    let (ts, ts_key, token) = world.enrol_node("token-service", T0);
    let grants = wal_writers(&[&gw], &ts);
    let op = OperationId::from_random([1; 16]);
    let jti = Jti::from_random([2; 16]);
    let chain = Arc::new(enrolled.chain);
    let intent = |op: &OperationId| {
        WalRecord::sign(&Statement::Intent(make_intent(&gw, op, T0)), &gw_key)
            .unwrap()
            .with_chain(chain.clone())
    };
    let records = [
        intent(&op),
        WalRecord::sign(
            &Statement::Mint(make_mint(&ts, Some(op.clone()), jti.clone(), T0)),
            &ts_key,
        )
        .unwrap()
        .with_chain(Arc::new(token.chain)),
        WalRecord::sign(
            &Statement::Outcome(DispatchOutcome {
                operation_id: op.clone(),
                node: gw.clone(),
                time: T0,
                outcome: Outcome::Committed,
                backend_reference: None,
                response_withheld: false,
                resolved_by: None,
            }),
            &gw_key,
        )
        .unwrap()
        .with_chain(chain.clone()),
    ];
    let expected = BTreeSet::from(REPLICAS.map(spiffe));
    let data = TempDir::new().unwrap();
    let head = TempDir::new().unwrap();
    let key = Secret::random().unwrap();
    let members = BTreeSet::from([NodeInstanceId::new(gw.clone(), Some(default_pod_uid()))]);
    let config = || JournalConfig {
        data_dir: data.path(),
        head_dir: head.path(),
        identity: world.ledger_id.clone(),
        partition: Namespace::parse("claims").unwrap(),
        key: &key,
        roots: &world.roots,
        members: &members,
        limits: ReplicaLimits::DEFAULT,
    };
    let mut journal = DurableAuditLedger::create(config()).unwrap();
    journal.register_node_chain((*chain).clone(), T0).unwrap();
    let complete = scan(&world, &grants, [&records; 3]).await;
    let at = T0.plus(Duration::from_secs(600));
    let alerts = journal.reconcile_union(&complete, &expected, at).unwrap();
    assert!(!alerts.is_clean());
    let before = journal.last_scan().unwrap().unwrap().clone();
    assert!(before.alerts > 0);
    let mut body = sample_receipt_body(&gw, 1, T0, Some(op), Some(jti));
    body.txn = Txn::from_random([0x22; 16]);
    let (receipt, _) = SignedReceipt::sign(body, None, &gw_key).unwrap();
    journal.append_receipt(receipt, at).unwrap();
    let floor = journal.head().unwrap();
    drop(journal);

    let mut journal = DurableAuditLedger::open(config(), floor).unwrap();
    assert_eq!(journal.last_scan().unwrap(), Some(&before));
    // A majority still has every record but a single replica lost its head.
    let stale = scan(&world, &grants, [&records, &records, &records[..2]]).await;
    assert!(matches!(
        journal.reconcile_union(&stale, &expected, at),
        Err(AuditStorageError::ReplicaRegression)
    ));
    // Equal counts cannot mask the removal of a previously verified writer statement.
    let mut changed = records.clone();
    changed[0] = intent(&OperationId::from_random([3; 16]));
    let replacement = scan(&world, &grants, [&changed; 3]).await;
    assert_eq!(replacement.heads(), complete.heads());
    assert!(matches!(
        journal.reconcile_union(&replacement, &expected, at),
        Err(AuditStorageError::ReplicaRegression)
    ));
    assert!(matches!(
        journal.reconcile_union(&complete, &BTreeSet::new(), at),
        Err(AuditStorageError::ReplicaRegression)
    ));
    assert!(matches!(
        journal.reconcile_union(&complete, &expected, T0),
        Err(AuditStorageError::ReplicaRegression)
    ));
    assert_eq!(journal.head().unwrap(), floor);
    assert!(
        journal
            .reconcile_union(&complete, &expected, at)
            .unwrap()
            .is_clean()
    );
    let final_head = journal.head().unwrap();
    drop(journal);
    let journal = DurableAuditLedger::open(config(), final_head).unwrap();
    let latest = journal.last_scan().unwrap().unwrap();
    assert_eq!(latest.receipts_through, floor);
    assert_eq!(latest.alerts, 0);
    assert_eq!(latest.findings, 0);
}

#[tokio::test]
async fn task_grant_removal_triggers_replica_regression_and_historical_rotations_verify() {
    use tatarus_audit_ledger::{AuditLedger, LedgerError};
    use tatarus_core::{
        ActionClass, GrantBound, GrantClause, GrantIssuer, GrantProof, GrantSelector, PersonId,
        SignedTaskGrant, Subject, TaskGrant, TicketId,
    };
    use tatarus_wal::{StatementKind, statement::GrantRecord};

    let world = AuditTestWorld::new();
    let (gw, gw_key_1, enrolled_1) = world.enrol_node("gateway", T0);
    let (ts, _ts_key, _token) = world.enrol_node("token-service", T0);
    let grants = wal_writers(&[&gw], &ts).allow_writer(gw.clone(), [StatementKind::TaskGrant]);

    let op = OperationId::from_random([0x41; 16]);
    let chain_1 = Arc::new(enrolled_1.chain.clone());
    let signed_grant = SignedTaskGrant {
        subject: TaskGrant {
            txn: Txn::from_random([0x42; 16]),
            sub: Subject::parse("usr_abcdef0123456789").unwrap(),
            actor: spiffe("planner"),
            registry_digest: tatarus_core::Sha256Digest::from_bytes([0x43; 32]),
            issuer: GrantIssuer::Owner(PersonId::parse("person:alice").unwrap()),
            issued_at: T0,
            expires_at: T0.plus(Duration::from_secs(300)),
            nonce: TicketId::from_random([0x44; 16]),
            clauses: vec![GrantClause {
                selector: GrantSelector::Class(ActionClass::InternalRecord),
                argument: "target".to_owned(),
                bound: GrantBound::Equals("\"v1\"".to_owned()),
            }],
        },
        proof: GrantProof::Owner {
            challenge_id: [0x45; 32],
            credential_id: "cred-1".to_owned(),
            authenticator_data: vec![0x46; 37],
            client_data_json: br#"{"type":"webauthn.get"}"#.to_vec(),
            signature: vec![0x47; 64],
        },
    };
    let grant_rec = WalRecord::sign(
        &Statement::TaskGrant(Box::new(GrantRecord {
            operation_id: op.clone(),
            node: gw.clone(),
            time: T0,
            grant: signed_grant,
        })),
        &gw_key_1,
    )
    .unwrap()
    .with_chain(chain_1.clone());
    let intent_rec = WalRecord::sign(&Statement::Intent(make_intent(&gw, &op, T0)), &gw_key_1)
        .unwrap()
        .with_chain(chain_1);

    let with_grant = [grant_rec, intent_rec.clone()];
    let expected = BTreeSet::from(REPLICAS.map(spiffe));
    let data = TempDir::new().unwrap();
    let head = TempDir::new().unwrap();
    let key = Secret::random().unwrap();
    let members = BTreeSet::from([NodeInstanceId::new(gw.clone(), Some(default_pod_uid()))]);
    let mut journal = DurableAuditLedger::create(JournalConfig {
        data_dir: data.path(),
        head_dir: head.path(),
        identity: world.ledger_id.clone(),
        partition: Namespace::parse("claims").unwrap(),
        key: &key,
        roots: &world.roots,
        members: &members,
        limits: ReplicaLimits::DEFAULT,
    })
    .unwrap();

    let union_full = scan(&world, &grants, [&with_grant; 3]).await;
    assert_eq!(union_full.records().task_grants.len(), 1);
    journal
        .reconcile_union(&union_full, &expected, T0.plus(Duration::from_secs(30)))
        .unwrap();

    // Negative (D4-05): Replacing `TaskGrant` with another record while preserving head positions
    // must be caught as `ReplicaRegression`.
    let other_op = OperationId::from_random([0x48; 16]);
    let other_intent = WalRecord::sign(
        &Statement::Intent(make_intent(&gw, &other_op, T0)),
        &gw_key_1,
    )
    .unwrap()
    .with_chain(Arc::new(enrolled_1.chain.clone()));
    let dropped_grant = [other_intent, intent_rec];
    let union_dropped = scan(&world, &grants, [&dropped_grant; 3]).await;
    assert!(matches!(
        journal.reconcile_union(&union_dropped, &expected, T0.plus(Duration::from_secs(60))),
        Err(AuditStorageError::ReplicaRegression)
    ));

    // Positive + Negative (D4-01): Historical receipt stream replay across expired + rotated
    // node certificates succeeds at `T0 + 10d` (after both 7-day node certificates and the 12h
    // enrolment certificate have expired), while live `register_node_chain` and retired-key
    // post-rotation receipts fail.
    let rot_at = T0.plus(Duration::from_secs(2 * 3600));
    let (_, gw_key_2, enrolled_2) = world.enrol_node("gateway", rot_at);
    let replay_now = T0.plus(Duration::from_secs(10 * 24 * 3600));

    let (r1, link1) = SignedReceipt::sign(
        sample_receipt_body(&gw, 1, T0.plus(Duration::from_secs(10)), None, None),
        None,
        &gw_key_1,
    )
    .unwrap();
    let (r2, link2) = SignedReceipt::sign(
        sample_receipt_body(&gw, 2, rot_at.plus(Duration::from_secs(10)), None, None),
        Some(link1),
        &gw_key_2,
    )
    .unwrap();

    let mut replayed = AuditLedger::new(world.ledger_id.clone());
    assert!(
        replayed
            .register_node_chain(enrolled_1.chain.clone(), &world.roots, replay_now)
            .is_err()
    );
    replayed
        .register_historical_node_chain(enrolled_1.chain, &world.roots, replay_now)
        .unwrap();
    replayed
        .append_historical_receipt(&r1, &world.roots, replay_now)
        .unwrap();
    replayed
        .register_historical_node_chain(enrolled_2.chain, &world.roots, replay_now)
        .unwrap();
    replayed
        .append_historical_receipt(&r2, &world.roots, replay_now)
        .unwrap();
    assert_eq!(replayed.chain_len(&gw), 2);

    // Negative: retired `gw_key_1` attempting to sign seq 3 after rotation to `gw_key_2` is refused.
    let (forged_r3, _) = SignedReceipt::sign(
        sample_receipt_body(&gw, 3, rot_at.plus(Duration::from_secs(20)), None, None),
        Some(link2),
        &gw_key_1,
    )
    .unwrap();
    assert!(matches!(
        replayed.append_historical_receipt(&forged_r3, &world.roots, replay_now),
        Err(LedgerError::InvalidSignature(_))
    ));
}
