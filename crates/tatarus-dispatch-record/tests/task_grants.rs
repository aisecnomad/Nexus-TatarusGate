//! Owner-signed grants travel intact through the recorder and the WAL. The
//! approval verifier checks the owner, the recorder checks which call uses
//! that evidence, and a reader can repeat both checks from durable records.
#![cfg(test)]

mod common;
#[path = "../../tatarus-approval/tests/common/owner_grant.rs"]
mod owner_grant;

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_approval::{RelyingParty, VerifiedTaskGrant};
use tatarus_core::{GrantBound, GrantClause, GrantSelector, Reason, Txn};
use tatarus_crypto::sha256;
use tatarus_dispatch_record::{CallByDigest, IntentByDigest, IntentFacts, IntentRefused};
use tatarus_registry::Registry;
use tatarus_wal::reconcile::VerifiedRecords;

use common::{Event, HOUR, Mode, NOW, PAYLOAD, Rig, dangerous_tool, facts, operation, rig};
use owner_grant::support::{ORIGIN, RP_ID};

const REMAINING: Duration = Duration::from_secs(30);

fn granted_call() -> (IntentFacts, Registry) {
    let mut call = facts();
    let clause = GrantClause {
        selector: GrantSelector::Tool {
            backend: call.backend.clone(),
            tool: call.tool.clone(),
        },
        argument: "to".to_owned(),
        bound: GrantBound::Equals(r#""acct-7""#.to_owned()),
    };
    let (verified, registry) = owner_grant::owner_grant_with_registry(
        &call.txn,
        &call.sub,
        &call.actor,
        NOW.minus(HOUR).plus(REMAINING),
        vec![clause],
        |file| file.version = call.registry_version,
    );
    call.task_grant = Some(Box::new(verified.record().clone()));
    (call, registry)
}

async fn record(rig: &Rig, facts: IntentFacts) -> Result<IntentByDigest, IntentRefused> {
    rig.recorder
        .record_by_digest(
            CallByDigest {
                operation: &operation(),
                target: &dangerous_tool(),
                request_digest: &sha256(PAYLOAD),
            },
            facts,
        )
        .await
}

fn read(rig: &Rig) -> VerifiedRecords {
    rig.replicas.sorted(&rig.pki.roots)
}

#[tokio::test]
async fn the_grant_reaches_quorum_before_the_intent_and_the_reader_rechecks_its_owner() {
    let rig = rig();
    rig.replicas.set(&[Mode::Ack, Mode::Ack, Mode::Refuse]);
    let (call, registry) = granted_call();
    let open = record(&rig, call).await.unwrap();
    let mut records = read(&rig);
    assert_eq!(records.intents.len(), 1);
    let intent = &records.intents[0];
    assert_eq!(intent.digest(), open.intent().unwrap().digest());
    let grant = records.task_grant_for(intent).unwrap();
    let rp = RelyingParty::new(ORIGIN, RP_ID).unwrap();
    let verified = VerifiedTaskGrant::verify(
        grant.statement().grant.clone(),
        &registry,
        &rp,
        intent.statement().time,
    )
    .unwrap();
    assert_eq!(
        intent.statement().task_grant_digest,
        Some(verified.digest())
    );
    assert_eq!(intent.statement().call_deadline, NOW.plus(REMAINING));
    assert!(intent.statement().call_deadline < facts().call_deadline);

    let prior_replicas: BTreeSet<_> = rig
        .replicas
        .timeline
        .lock()
        .unwrap()
        .iter()
        .take_while(
            |event| !matches!(event, Event::Acked { digest, .. } if *digest == intent.digest()),
        )
        .filter_map(|event| match event {
            Event::Acked { replica, digest } if *digest == grant.digest() => Some(*replica),
            Event::Acked { .. } | Event::PayloadSent(_) => None,
        })
        .collect();
    assert_eq!(prior_replicas.len(), 2);
    let stored = rig.replicas.stored_by_a_real_replica(&rig.pki.roots).await;
    assert_eq!(stored.len(), 2);
    for result in stored {
        result.unwrap();
    }

    // A digest without the underlying issuer evidence cannot explain a call.
    let receipts = tatarus_wal::ReceiptSummary::new([]);
    assert!(records.reconcile(&receipts, &[], NOW).is_empty());
    records.task_grants.clear();
    let findings = records.reconcile(&receipts, &[], NOW);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].kind,
        tatarus_wal::FindingKind::TaskGrantDisagreement
    );
    assert_eq!(findings[0].operation_id, Some(operation()));
    assert!(records.task_grant_for(intent).is_none());
    let _ = open.not_sent().await;
}

#[tokio::test]
async fn another_tree_or_an_expired_grant_never_reaches_the_wal() {
    let rig = rig();
    let (call, _) = granted_call();
    let mut other = call.clone();
    other.txn = Txn::from_random([9; 16]);
    assert_eq!(
        record(&rig, other).await.unwrap_err().reason(),
        Reason::PolicyError
    );
    rig.clock.advance(REMAINING);
    assert_eq!(
        record(&rig, call).await.unwrap_err().reason(),
        Reason::PolicyError
    );
    assert_eq!(rig.replicas.appends_attempted(), 0);
}

#[tokio::test]
async fn a_grant_on_only_one_replica_never_releases_an_intent() {
    let rig = rig();
    rig.replicas.set(&[Mode::Ack, Mode::Refuse, Mode::Refuse]);
    let (call, _) = granted_call();
    let mut refused = record(&rig, call).await.unwrap_err();
    assert_eq!(refused.reason(), Reason::RecordUnavailable);
    assert!(refused.take_close().is_none());
    let records = read(&rig);
    assert!(records.intents.is_empty());
    assert!(records.outcomes.is_empty());
    assert!(records.task_grants.len() <= 1);
}

#[tokio::test]
async fn a_grant_requires_a_durable_intent_even_on_a_read() {
    use tatarus_dispatch_record::{RecordPolicy, RecorderConfig};
    let config = RecorderConfig::new(RecordPolicy::StateChangingOrHighImpact, HOUR).unwrap();
    let rig = common::rig_with(
        tatarus_core::KeyCustody::Hardware,
        vec![Mode::Ack; 3],
        common::GENEROUS,
        config,
    );
    let (mut details, _) = granted_call();
    details.approval_h = None;
    let forward = common::forward(
        &common::call(common::harmless_tool()),
        common::harmless_tool(),
        None,
    );
    let (_, open) = rig
        .recorder
        .dispatch(forward, details)
        .await
        .unwrap()
        .into_parts();
    let records = read(&rig);
    let intent = &records.intents[0];
    assert!(!intent.statement().high_impact);
    assert!(records.task_grant_for(intent).is_some());
    let (mut refused, _) = open.not_sent().await.into_parts();
    assert!(refused.take_debt().is_some());
}
