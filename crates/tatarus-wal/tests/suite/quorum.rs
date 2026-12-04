//! The quorum logic, against a transport that is told what each replica does.
//!
//! The scripted replicas answer after real, short delays: the tokio build of
//! this workspace has no paused clock, and the deadline is part of what is
//! being tested. Every test that depends on being late leaves a gap of
//! several times the scheduling noise of a loaded machine.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tatarus_core::{KeyCustody, Reason, Sha256Digest, SpiffeId};
use tatarus_net::Address;
use tatarus_wal::client::{BoxFuture, NoQuorumCause, ReplicaSpec};
use tatarus_wal::{
    ReplicaAck, Replication, ReplicationMode, Statement, Transport, TransportError, WalClient,
    WalError, WalRecord,
};
use tokio::time::Instant;

use crate::common::{NOW, Pki, digest, engine, intent, spiffe};

/// What one scripted replica does when it is sent the record.
#[derive(Clone, Copy)]
enum Script {
    /// Acknowledges the record after `delay_ms`.
    Ack { delay_ms: u64 },
    /// Acknowledges, but names another replica as the one answering.
    AckAs { replica: usize, delay_ms: u64 },
    /// Acknowledges a record with another digest.
    AckOtherDigest { delay_ms: u64 },
    /// Refuses, after `delay_ms`.
    Refuse { delay_ms: u64 },
    /// Holds the runtime's one thread for `block_ms`, then acknowledges. The
    /// acknowledgement is ready when the client's task polls it, so only the
    /// client reading it after the deadline can make it late.
    BlockThenAck { block_ms: u64 },
    /// Never answers.
    Silent,
    /// Panics.
    Panic { delay_ms: u64 },
}

struct Scripted {
    scripts: Vec<Script>,
    identities: Vec<SpiffeId>,
    started: AtomicUsize,
}

impl Scripted {
    fn new(scripts: Vec<Script>) -> Arc<Self> {
        Arc::new(Self {
            identities: (0..scripts.len()).map(replica_id).collect(),
            scripts,
            started: AtomicUsize::new(0),
        })
    }
}

fn replica_id(n: usize) -> SpiffeId {
    spiffe("wal", &format!("replica-{n}"))
}

fn spec(n: usize) -> ReplicaSpec {
    ReplicaSpec {
        address: Address::new(
            "127.0.0.1",
            7000_u16.saturating_add(u16::try_from(n).unwrap()),
        )
        .unwrap(),
        identity: replica_id(n),
    }
}

impl Transport for Scripted {
    fn append<'a>(
        &'a self,
        replica: &'a ReplicaSpec,
        record: &'a WalRecord,
        _deadline: Instant,
    ) -> BoxFuture<'a, Result<ReplicaAck, TransportError>> {
        Box::pin(async move {
            self.started.fetch_add(1, Ordering::SeqCst);
            let slot = self
                .identities
                .iter()
                .position(|id| *id == replica.identity)
                .unwrap();
            let sleep = |ms: u64| tokio::time::sleep(Duration::from_millis(ms));
            match self.scripts[slot] {
                Script::Ack { delay_ms } => {
                    sleep(delay_ms).await;
                    Ok(ack(replica_id(slot), record.digest()))
                }
                Script::AckAs { replica, delay_ms } => {
                    sleep(delay_ms).await;
                    Ok(ack(replica_id(replica), record.digest()))
                }
                Script::AckOtherDigest { delay_ms } => {
                    sleep(delay_ms).await;
                    Ok(ack(replica_id(slot), digest(0xEE)))
                }
                Script::Refuse { delay_ms } => {
                    sleep(delay_ms).await;
                    Err(TransportError::Refused(Reason::RecordUnavailable))
                }
                Script::BlockThenAck { block_ms } => {
                    std::thread::sleep(Duration::from_millis(block_ms));
                    Ok(ack(replica_id(slot), record.digest()))
                }
                Script::Silent => {
                    std::future::pending::<()>().await;
                    Err(TransportError::Deadline)
                }
                Script::Panic { delay_ms } => {
                    sleep(delay_ms).await;
                    panic!("a replica task panicked on purpose");
                }
            }
        })
    }
}

fn ack(replica: SpiffeId, digest: Sha256Digest) -> ReplicaAck {
    ReplicaAck::new(replica, digest, 1)
}

fn a_record() -> WalRecord {
    let pki = Pki::new(KeyCustody::Hardware);
    let node = pki.node(&engine());
    pki.sign(&node, &Statement::Intent(intent(&engine(), 1, NOW)))
}

fn quorum_client(scripts: Vec<Script>, deadline_ms: u64) -> (WalClient, Arc<Scripted>) {
    let transport = Scripted::new(scripts);
    let specs: Vec<ReplicaSpec> = (0..transport.scripts.len()).map(spec).collect();
    let replication = Replication::quorum(specs, 2).unwrap();
    (
        WalClient::with_deadline(
            replication,
            transport.clone(),
            Duration::from_millis(deadline_ms),
        ),
        transport,
    )
}

fn acked(durable: &tatarus_wal::Durable) -> BTreeSet<SpiffeId> {
    durable.acks().iter().map(|a| a.replica().clone()).collect()
}

const FAST: Script = Script::Ack { delay_ms: 1 };
const GENEROUS_MS: u64 = 2_000;

// ---- Acceptance -----------------------------------------------------------

#[tokio::test]
async fn two_fast_acknowledgements_make_a_quorum_without_waiting_for_the_third() {
    let (client, _) = quorum_client(vec![FAST, FAST, Script::Silent], GENEROUS_MS);
    let record = a_record();
    let started = std::time::Instant::now();
    let durable = client.append(&record).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(GENEROUS_MS / 2),
        "the client waited for the silent replica"
    );
    assert_eq!(durable.digest(), record.digest());
    assert_eq!(durable.acks().len(), 2);
    assert_eq!(
        acked(&durable),
        [replica_id(0), replica_id(1)].into_iter().collect()
    );
    assert!(durable.acks().iter().all(|a| a.digest() == record.digest()));
    assert_eq!(
        durable.mode(),
        ReplicationMode::Quorum {
            replicas: 3,
            quorum: 2
        }
    );
}

#[tokio::test]
async fn the_quorum_is_reached_by_whichever_two_answer_first() {
    let (client, _) = quorum_client(
        vec![
            Script::Ack { delay_ms: 80 },
            Script::Ack { delay_ms: 1 },
            Script::Ack { delay_ms: 20 },
        ],
        GENEROUS_MS,
    );
    let durable = client.append(&a_record()).await.unwrap();
    assert_eq!(
        acked(&durable),
        [replica_id(1), replica_id(2)].into_iter().collect()
    );
}

#[tokio::test]
async fn one_failed_replica_does_not_stop_a_quorum_of_the_others() {
    let (client, _) = quorum_client(
        vec![
            Script::Refuse { delay_ms: 1 },
            FAST,
            Script::Ack { delay_ms: 10 },
        ],
        GENEROUS_MS,
    );
    let durable = client.append(&a_record()).await.unwrap();
    assert_eq!(durable.acks().len(), 2);
    assert!(!acked(&durable).contains(&replica_id(0)));
}

#[tokio::test]
async fn the_record_is_sent_to_every_replica_even_after_the_quorum_is_reached() {
    let (client, transport) =
        quorum_client(vec![FAST, FAST, Script::Ack { delay_ms: 30 }], GENEROUS_MS);
    client.append(&a_record()).await.unwrap();
    // The third replica was sent the record when the others were: a quorum
    // is the least that must be durable, not the most that is.
    tokio::time::timeout(Duration::from_secs(5), async {
        while transport.started.load(Ordering::SeqCst) < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

// ---- Refusal --------------------------------------------------------------

#[tokio::test]
async fn one_acknowledgement_and_two_failures_is_no_quorum_and_does_not_wait_for_the_deadline() {
    let (client, _) = quorum_client(
        vec![
            FAST,
            Script::Refuse { delay_ms: 1 },
            Script::Refuse { delay_ms: 1 },
        ],
        GENEROUS_MS,
    );
    // The record is built before the clock starts: a PKI takes about 100 ms to
    // build, and the bound below is a fraction of the deadline.
    let record = a_record();
    let started = std::time::Instant::now();
    let error = client.append(&record).await.unwrap_err();
    assert_eq!(
        error,
        WalError::NoQuorum {
            acked: 1,
            needed: 2,
            cause: NoQuorumCause::TooManyFailures
        }
    );
    assert!(
        started.elapsed() < Duration::from_millis(GENEROUS_MS / 2),
        "the client waited out the deadline for an answer that cannot matter"
    );
}

#[tokio::test]
async fn three_slow_replicas_are_no_quorum_at_the_deadline() {
    // The replicas answer far later than the deadline. The upper bound sits
    // well above the deadline and well below that answer, so a busy test
    // runtime can be late without the test mistaking a deadline for a wait
    // on the replicas.
    let slow = Script::Ack { delay_ms: 5_000 };
    let (client, _) = quorum_client(vec![slow, slow, slow], 100);
    let record = a_record();
    let started = std::time::Instant::now();
    let error = client.append(&record).await.unwrap_err();
    let elapsed = started.elapsed();
    assert_eq!(
        error,
        WalError::NoQuorum {
            acked: 0,
            needed: 2,
            cause: NoQuorumCause::Deadline
        }
    );
    assert!(elapsed >= Duration::from_millis(90), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(2_000), "{elapsed:?}");
}

#[tokio::test]
async fn two_acknowledgements_that_arrive_just_after_the_deadline_are_an_error() {
    let late = Script::Ack { delay_ms: 150 };
    let (client, _) = quorum_client(vec![late, late, Script::Silent], 100);
    let error = client.append(&a_record()).await.unwrap_err();
    assert!(matches!(
        error,
        WalError::NoQuorum {
            acked: 0,
            cause: NoQuorumCause::Deadline,
            ..
        }
    ));
}

#[tokio::test]
async fn acknowledgements_that_were_ready_in_time_but_are_read_after_the_deadline_are_late() {
    // The replicas answer without waiting, but the runtime's only thread is
    // held past the deadline before the client can read their answers. A
    // write is durable only if it was known to be before the deadline, so an
    // answer read after it counts for nothing, whatever it says.
    let held = Script::BlockThenAck { block_ms: 150 };
    let (client, _) = quorum_client(vec![held, held, Script::Silent], 50);
    let error = client.append(&a_record()).await.unwrap_err();
    assert!(matches!(
        error,
        WalError::NoQuorum {
            acked: 0,
            needed: 2,
            cause: NoQuorumCause::Deadline
        }
    ));
}

#[tokio::test]
async fn the_same_two_acknowledgements_inside_the_deadline_are_a_quorum() {
    // The control for the test above: only the timing differs.
    let early = Script::Ack { delay_ms: 20 };
    let (client, _) = quorum_client(vec![early, early, Script::Silent], 500);
    assert!(client.append(&a_record()).await.is_ok());
}

#[tokio::test]
async fn an_acknowledgement_that_arrives_late_is_ignored_even_with_one_on_time() {
    let (client, _) = quorum_client(
        vec![FAST, Script::Silent, Script::Ack { delay_ms: 400 }],
        100,
    );
    let error = client.append(&a_record()).await.unwrap_err();
    assert!(matches!(
        error,
        WalError::NoQuorum {
            acked: 1,
            needed: 2,
            cause: NoQuorumCause::Deadline
        }
    ));
}

#[tokio::test]
async fn a_zero_deadline_never_makes_a_record_durable() {
    let (client, _) = quorum_client(vec![FAST, FAST, FAST], 0);
    assert!(client.append(&a_record()).await.is_err());
}

#[tokio::test]
async fn a_deadline_too_long_to_represent_fails_closed() {
    let transport = Scripted::new(vec![FAST, FAST, FAST]);
    let specs: Vec<ReplicaSpec> = (0..3).map(spec).collect();
    let client = WalClient::with_deadline(
        Replication::quorum(specs, 2).unwrap(),
        transport,
        Duration::MAX,
    );
    assert!(client.append(&a_record()).await.is_err());
}

// ---- Counting -------------------------------------------------------------

#[tokio::test]
async fn one_replica_answering_for_another_is_not_counted_twice() {
    // Replica 1 acknowledges as replica 0. Replica 0's own acknowledgement
    // counts once, and nothing else is acknowledged.
    let (client, _) = quorum_client(
        vec![
            FAST,
            Script::AckAs {
                replica: 0,
                delay_ms: 1,
            },
            Script::Refuse { delay_ms: 1 },
        ],
        GENEROUS_MS,
    );
    let error = client.append(&a_record()).await.unwrap_err();
    assert!(matches!(
        error,
        WalError::NoQuorum {
            acked: 1,
            needed: 2,
            ..
        }
    ));
}

#[tokio::test]
async fn an_acknowledgement_in_another_replicas_name_does_not_replace_the_real_one() {
    // The impostor answers first and is refused; the honest third replica
    // still makes the quorum with the first.
    let (client, _) = quorum_client(
        vec![
            Script::Ack { delay_ms: 40 },
            Script::AckAs {
                replica: 0,
                delay_ms: 1,
            },
            Script::Ack { delay_ms: 60 },
        ],
        GENEROUS_MS,
    );
    let durable = client.append(&a_record()).await.unwrap();
    assert_eq!(
        acked(&durable),
        [replica_id(0), replica_id(2)].into_iter().collect()
    );
}

#[tokio::test]
async fn an_acknowledgement_for_another_digest_is_not_counted() {
    let wrong = Script::AckOtherDigest { delay_ms: 1 };
    let (client, _) = quorum_client(vec![FAST, wrong, wrong], GENEROUS_MS);
    let error = client.append(&a_record()).await.unwrap_err();
    assert!(matches!(
        error,
        WalError::NoQuorum {
            acked: 1,
            needed: 2,
            cause: NoQuorumCause::TooManyFailures
        }
    ));
}

#[tokio::test]
async fn a_wrong_digest_from_one_replica_leaves_the_others_to_make_the_quorum() {
    let (client, _) = quorum_client(
        vec![
            FAST,
            Script::AckOtherDigest { delay_ms: 1 },
            Script::Ack { delay_ms: 10 },
        ],
        GENEROUS_MS,
    );
    let record = a_record();
    let durable = client.append(&record).await.unwrap();
    assert!(durable.acks().iter().all(|a| a.digest() == record.digest()));
    assert!(!acked(&durable).contains(&replica_id(1)));
}

// ---- A transport that breaks ----------------------------------------------

#[tokio::test]
async fn a_replica_task_that_panics_is_a_failure_and_not_a_hang() {
    let (client, _) = quorum_client(
        vec![
            Script::Panic { delay_ms: 1 },
            Script::Ack { delay_ms: 40 },
            Script::Ack { delay_ms: 40 },
        ],
        GENEROUS_MS,
    );
    assert_eq!(client.append(&a_record()).await.unwrap().acks().len(), 2);

    let (client, _) = quorum_client(
        vec![
            Script::Panic { delay_ms: 1 },
            Script::Panic { delay_ms: 1 },
            Script::Panic { delay_ms: 1 },
        ],
        GENEROUS_MS,
    );
    let record = a_record();
    let started = std::time::Instant::now();
    assert!(client.append(&record).await.is_err());
    assert!(started.elapsed() < Duration::from_millis(GENEROUS_MS / 2));
}

#[tokio::test]
async fn a_replica_task_that_panics_fails_its_own_slot_and_no_other() {
    // The panic is the second replica's. Charged to the first slot still
    // waiting, it would drop the first replica's acknowledgement and leave the
    // panicked slot waiting, so the quorum of two would be missed until the
    // deadline although two replicas answer.
    let (client, _) = quorum_client(
        vec![
            Script::Ack { delay_ms: 40 },
            Script::Panic { delay_ms: 1 },
            Script::Ack { delay_ms: 40 },
        ],
        GENEROUS_MS,
    );
    let record = a_record();
    let started = std::time::Instant::now();
    let durable = client.append(&record).await.unwrap();
    assert!(started.elapsed() < Duration::from_millis(GENEROUS_MS / 2));
    assert_eq!(
        acked(&durable),
        [replica_id(0), replica_id(2)].into_iter().collect()
    );
}

#[tokio::test]
async fn two_panics_among_three_replicas_make_the_quorum_impossible_at_once() {
    // A panic is a failure of its own slot. Counted for nobody, the two slots
    // would go on waiting and the client would take the third replica's
    // acknowledgement into a count that is already lost.
    let (client, _) = quorum_client(
        vec![
            Script::Panic { delay_ms: 1 },
            Script::Panic { delay_ms: 1 },
            Script::Ack { delay_ms: 300 },
        ],
        GENEROUS_MS,
    );
    let error = client.append(&a_record()).await.unwrap_err();
    assert!(matches!(
        error,
        WalError::NoQuorum {
            acked: 0,
            needed: 2,
            cause: NoQuorumCause::TooManyFailures
        }
    ));
}

// ---- Single replica -------------------------------------------------------

#[tokio::test]
async fn a_single_replica_is_a_quorum_of_one_and_says_so() {
    let transport = Scripted::new(vec![FAST]);
    let client = WalClient::with_deadline(
        Replication::single(spec(0)),
        transport,
        Duration::from_millis(GENEROUS_MS),
    );
    assert_eq!(client.mode(), ReplicationMode::Single);
    let durable = client.append(&a_record()).await.unwrap();
    assert_eq!(durable.mode(), ReplicationMode::Single);
    assert_eq!(durable.acks().len(), 1);
}

#[tokio::test]
async fn a_single_replica_that_fails_is_no_quorum() {
    let transport = Scripted::new(vec![Script::Refuse { delay_ms: 1 }]);
    let client = WalClient::with_deadline(
        Replication::single(spec(0)),
        transport,
        Duration::from_millis(GENEROUS_MS),
    );
    assert_eq!(
        client.append(&a_record()).await.unwrap_err(),
        WalError::NoQuorum {
            acked: 0,
            needed: 1,
            cause: NoQuorumCause::TooManyFailures
        }
    );
}

#[tokio::test]
async fn no_quorum_is_a_503_before_dispatch() {
    let (client, _) = quorum_client(vec![Script::Silent, Script::Silent, Script::Silent], 30);
    let error = client.append(&a_record()).await.unwrap_err();
    assert_eq!(error.reason(), Reason::RecordUnavailable);
    let refusal = error.refusal(tatarus_core::Stage::Dispatch);
    assert_eq!(refusal.http_status(), 503);
    assert!(
        refusal.retry_after_secs.is_some(),
        "an outage invites a retry"
    );
}

#[tokio::test]
async fn the_client_reports_its_deadline_and_defaults_to_the_specifications() {
    let transport = Scripted::new(vec![FAST, FAST, FAST]);
    let specs: Vec<ReplicaSpec> = (0..3).map(spec).collect();
    let client = WalClient::new(Replication::quorum(specs, 2).unwrap(), transport);
    assert_eq!(
        client.deadline(),
        tatarus_core::limits::audit::WAL_WRITE_DEADLINE
    );
}
