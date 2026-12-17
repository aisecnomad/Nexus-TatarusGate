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
