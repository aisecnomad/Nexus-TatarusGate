//! The replica as an operator runs it: the binary, started from files on
//! disk, admitting writers over mutual TLS under the grants of a signed
//! access document, keeping its log across restarts, and refusing to start
//! on a document it must not run on.
//!
//! Every replica here is a process of its own on a loopback port the
//! operating system chose.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::{
    DEPLOYMENT, PATIENCE, Process, ReplicaFiles, World, auditor, engine, grants, pod, replica_id,
    replicas, spiffe, token_service,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Clock, Reason, SpiffeId, SystemClock};
use tatarus_trust::sign_statement;
use tatarus_wal::client::NoQuorumCause;
use tatarus_wal::{
    ACCESS_PAYLOAD_TYPE, Durable, MtlsTransport, ReplicaSpec, Replication, SignedAccess,
    StatementKind, Transport, TransportError, WalAccess, WalClient, WalError, WalRecord,
};
use tokio::time::Instant;

/// A deadline long enough for a first handshake on a busy machine.
const DEADLINE: Duration = Duration::from_secs(10);

fn soon() -> Instant {
    Instant::now().checked_add(PATIENCE).unwrap()
}

/// Three replica processes of one deployment, all on one access document.
struct Cluster {
    world: World,
    files: Vec<ReplicaFiles>,
    running: Vec<Option<Process>>,
    specs: Vec<ReplicaSpec>,
}

impl Cluster {
    fn start(world: World, access: &[u8]) -> Self {
        let mut files: Vec<ReplicaFiles> = (0..3)
            .map(|n| ReplicaFiles::new(&world, n, access))
            .collect();
        let mut running = Vec::new();
        let mut specs = Vec::new();
        for (n, files) in files.iter_mut().enumerate() {
            let process = files.serve();
            // A restarted replica must come back where its writers look.
            files.pin_address(&world, process.address());
            specs.push(process.spec(&replica_id(n)));
            running.push(Some(process));
        }
        Self {
            world,
            files,
            running,
            specs,
        }
    }

    fn stop(&mut self, n: usize) -> String {
        self.running[n].take().expect("running").stop()
    }

    fn restart(&mut self, n: usize) {
        assert!(self.running[n].is_none());
        let process = self.files[n].serve();
        assert_eq!(process.spec(&replica_id(n)).address, self.specs[n].address);
        self.running[n] = Some(process);
    }

    fn transport(&self, caller: &SpiffeId) -> Arc<MtlsTransport> {
        Arc::new(MtlsTransport::new(self.world.client(caller, Some(&pod(1)))))
    }

    /// The quorum client a writer uses: two of the three.
    fn writer(&self, caller: &SpiffeId) -> WalClient {
        WalClient::with_deadline(
            Replication::quorum(self.specs.clone(), 2).unwrap(),
            self.transport(caller),
            DEADLINE,
        )
    }

    fn acknowledged(&self, write: &Durable) -> BTreeSet<usize> {
        self.specs
            .iter()
            .enumerate()
            .filter(|(_, spec)| write.acks().iter().any(|ack| ack.replica == spec.identity))
            .map(|(n, _)| n)
            .collect()
    }

    /// The digests replica `n` holds, read as the auditor.
    async fn held_by(&self, n: usize) -> Vec<tatarus_core::Sha256Digest> {
        let page = self
            .transport(&auditor())
            .read_page(&self.specs[n], 0, 100, soon())
            .await
            .unwrap();
        page.records
            .into_iter()
            .map(|record| WalRecord::from_envelope(record.envelope).unwrap().digest())
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn three_processes_hold_a_quorum_through_a_stop_and_keep_their_log() {
    let world = World::new();
    let access = world.access(1, &replicas(3), &grants());
    let mut cluster = Cluster::start(world, &access);
    let tokens = cluster.world.node(&token_service());
    let writer = cluster.writer(&token_service());

    // A mint record is durable once two processes have it on disk.
    let first = cluster.world.mint(&tokens, 1);
    let durable = writer.append(&first).await.unwrap();
    assert_eq!(durable.digest(), first.digest());
    assert!(durable.acks().len() >= 2);
    for ack in durable.acks() {
        assert!(replicas(3).contains(&ack.replica));
        assert_eq!(ack.digest, first.digest());
    }

    // The remaining write can still be in flight when append returns. Check
    // persistence only on the two replicas that acknowledged this record.
    let mut holders = cluster.acknowledged(&durable).into_iter();
    let first_stopped = holders.next().unwrap();
    let second_stopped = holders.next().unwrap();

    // One replica stopped: two of three is still a quorum.
    let said = cluster.stop(first_stopped);
    assert!(said.contains("receipt WAL replica stopped"), "{said}");
    let second = cluster.world.mint(&tokens, 2);
    writer.append(&second).await.unwrap();
    assert_eq!(
        cluster.held_by(second_stopped).await,
        vec![first.digest(), second.digest()]
    );

    // Two stopped: the write fails, and says that it is not durable.
    cluster.stop(second_stopped);
    let third = cluster.world.mint(&tokens, 3);
    let lost = writer.append(&third).await.unwrap_err();
    assert!(
        matches!(
            lost,
            WalError::NoQuorum {
                acked: 0 | 1,
                needed: 2,
                cause: NoQuorumCause::TooManyFailures | NoQuorumCause::Deadline,
            }
        ),
        "{lost:?}"
    );
    assert_eq!(lost.reason(), Reason::RecordUnavailable);

    // Both come back with what they held, and the same record is then
    // accepted: a retry sends the same bytes, and a replica holds a digest
    // once.
    cluster.restart(first_stopped);
    cluster.restart(second_stopped);
    let held = cluster.held_by(first_stopped).await;
    assert!(held.contains(&first.digest()), "{held:?}");
    assert_eq!(
        cluster.held_by(second_stopped).await,
        vec![first.digest(), second.digest()]
    );
    let written = writer.append(&third).await.unwrap();
    let retry = writer.append(&third).await.unwrap();
    let repeated = *cluster
        .acknowledged(&written)
        .intersection(&cluster.acknowledged(&retry))
        .next()
        .expect("two quorums share a replica");
    let held = cluster.held_by(repeated).await;
    assert_eq!(
        held.iter().filter(|d| **d == third.digest()).count(),
        1,
        "{held:?}"
    );

    // A replica that is killed, not stopped, also keeps what it acknowledged.
    cluster.running[second_stopped].take().unwrap().kill();
    cluster.restart(second_stopped);
    let after_kill = cluster.held_by(second_stopped).await;
    assert!(after_kill.contains(&first.digest()));
    assert!(after_kill.contains(&second.digest()));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_grants_of_the_signed_document_are_applied() {
    let world = World::new();
    let access = world.access(1, &replicas(1), &grants());
    let files = ReplicaFiles::new(&world, 0, &access);
    let replica = files.serve();
    let spec = replica.spec(&replica_id(0));
    let transport = |caller: &SpiffeId| MtlsTransport::new(world.client(caller, Some(&pod(1))));

    // The Token Service's mint record is admitted.
    let tokens = world.node(&token_service());
    let mint = world.mint(&tokens, 1);
    let ack = transport(&token_service())
        .append(&spec, &mint, soon())
        .await
        .unwrap();
    assert_eq!(ack.replica, replica_id(0));

    // The engine holds a real certificate and a real audit key, and its
    // grant is for intents and outcomes. Its mint record is refused.
    let engine_node = world.node(&engine());
    let forged = world.mint(&engine_node, 2);
    let refused = transport(&engine())
        .append(&spec, &forged, soon())
        .await
        .unwrap_err();
    assert!(matches!(refused, TransportError::Refused(_)), "{refused:?}");

    // A workload of the deployment that the document does not name: a valid
    // certificate, a valid audit key, and no grant.
    let stranger = spiffe("agents", "assistant");
    let stranger_node = world.node(&stranger);
    let refused = transport(&stranger)
        .append(&spec, &world.mint(&stranger_node, 3), soon())
        .await
        .unwrap_err();
    assert!(matches!(refused, TransportError::Refused(_)), "{refused:?}");
    // Nor may it read, or see the replica's health.
    assert!(matches!(
        transport(&stranger).read_page(&spec, 0, 10, soon()).await,
        Err(TransportError::Refused(Reason::RouteForbidden))
    ));
    assert!(matches!(
        transport(&stranger).health(&spec, soon()).await,
        Err(TransportError::Refused(Reason::RouteForbidden))
    ));
    // A writer may not read the log back either.
    assert!(matches!(
        transport(&token_service())
            .read_page(&spec, 0, 10, soon())
            .await,
        Err(TransportError::Refused(Reason::RouteForbidden))
    ));

    // A granted writer whose audit key is certified under other roots than
    // the pinned ones: the Token Service's own certificate on the
    // connection, and a mint record signed by a key that another
    // deployment's enrolment authority vouches for.
    let elsewhere = World::new();
    let foreign_node = elsewhere.node(&token_service());
    let refused = transport(&token_service())
        .append(&spec, &elsewhere.mint(&foreign_node, 4), soon())
        .await
        .unwrap_err();
    assert!(matches!(refused, TransportError::Refused(_)), "{refused:?}");
    // A caller whose workload certificate comes from another authority does
    // not get as far as a request.
    let refused = MtlsTransport::new(elsewhere.client(&token_service(), Some(&pod(1))))
        .append(&spec, &world.mint(&tokens, 5), soon())
        .await
        .unwrap_err();
    assert!(matches!(refused, TransportError::Send(_)), "{refused:?}");

    // The auditor reads, and finds the one record that was admitted.
    let page = transport(&auditor())
        .read_page(&spec, 0, 10, soon())
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(
        WalRecord::from_envelope(page.records[0].envelope.clone())
            .unwrap()
            .digest(),
        mint.digest()
    );
    let health = transport(&auditor()).health(&spec, soon()).await.unwrap();
    assert_eq!(health.last_position, page.last_position);
    assert_eq!(health.conflicts_refused, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_whose_certificate_names_no_pod_is_turned_away_unless_configured() {
    let world = World::new();
    let access = world.access(1, &replicas(1), &grants());
    let tokens = world.node(&token_service());
    let mint = world.mint(&tokens, 1);
    let without_pod = MtlsTransport::new(world.client(&token_service(), None));

    let files = ReplicaFiles::new(&world, 0, &access);
    let replica = files.serve();
    let refused = without_pod
        .append(&replica.spec(&replica_id(0)), &mint, soon())
        .await
        .unwrap_err();
    assert!(matches!(refused, TransportError::Send(_)), "{refused:?}");
    replica.stop();

    // A deployment whose writers hold certificates that name no pod says so.
    files.write_config(&world, |config| {
        config["require_pod_uid"] = serde_json::Value::Bool(false);
    });
    let replica = files.serve();
    without_pod
        .append(&replica.spec(&replica_id(0)), &mint, soon())
        .await
        .unwrap();
}

#[test]
fn the_configuration_has_no_member_that_names_a_grantee() {
    let world = World::new();
    let access = world.access(1, &replicas(1), &grants());
    for member in ["writers", "readers", "resolvers", "grants", "access_inline"] {
        let files = ReplicaFiles::new(&world, 0, &access);
        files.write_config(&world, |config| {
            config[member] = serde_json::json!([engine().as_str()]);
        });
        let said = files.serve_refused();
        assert!(said.contains("parse the configuration"), "{said}");
        assert!(!files.log_was_opened());
        let (ok, _, said) = files.check();
        assert!(!ok);
        assert!(said.contains("parse the configuration"), "{said}");
    }
}

#[test]
fn a_document_the_replica_must_not_run_on_stops_the_start() {
    let world = World::new();
    let good = world.access(1, &replicas(3), &grants());
    let refused_with = |access: &[u8], expected: &str| {
        let files = ReplicaFiles::new(&world, 0, access);
        let said = files.serve_refused();
        assert!(said.contains(expected), "expected {expected:?} in:\n{said}");
        // The replica did not open its log, and so cut nothing and locked
        // nothing, and it left nothing in its state directory: no version
        // and no lock file.
        assert!(!files.log_was_opened(), "{said}");
        assert_eq!(
            std::fs::read_dir(files.path("state")).unwrap().count(),
            0,
            "{said}"
        );
        let (ok, _, check) = files.check();
        assert!(!ok, "check-config accepted what serve refused");
        assert!(
            check.contains(expected),
            "expected {expected:?} in:\n{check}"
        );
    };

    // Signed by a key the trust roots do not hold.
    let outsider =
        tatarus_crypto::SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519).unwrap();
    refused_with(
        &world.access_signed_by(1, DEPLOYMENT, &replicas(3), &grants(), &outsider),
        "signature or payload is invalid",
    );
    // Signed by a person the roots know, who holds another role.
    refused_with(
        &world.access_signed_by(1, DEPLOYMENT, &replicas(3), &grants(), &world.policy_signer),
        "signature or payload is invalid",
    );
    // The administrator's document for another deployment's log.
    refused_with(
        &world.access_signed_by(1, "cluster-b", &replicas(3), &grants(), &world.admin),
        "for another deployment",
    );
    // A document that names other replicas than this one.
    let others = [replica_id(1), replica_id(2)].into_iter().collect();
    refused_with(
        &world.access(1, &others, &grants()),
        "does not name this replica",
    );
    // A document that makes this replica a writer of what it admits.
    let self_dealing = grants().allow_writer(replica_id(0), [StatementKind::MintRecord]);
    refused_with(
        &world.access(1, &replicas(3), &self_dealing),
        "grants a replica the writing of statements",
    );
    // A file with something after the envelope, and one that is not
    // canonical: the envelope with a space in front.
    let mut trailing = good.clone();
    trailing.extend_from_slice(b"\n{}");
    refused_with(&trailing, "not a signed envelope in canonical JSON");
    let mut spaced = b" ".to_vec();
    spaced.extend_from_slice(&good);
    refused_with(&spaced, "not a signed envelope in canonical JSON");
    // The administrator's signature from one document on the payload of
    // another: version 2 of the grants, which adds a writer, under the
    // signature that was made for version 1. The file is a well-formed
    // envelope in canonical form, so the only thing wrong is the signature.
    let wider = world.access(
        2,
        &replicas(3),
        &grants().allow_writer(spiffe("agents", "assistant"), [StatementKind::MintRecord]),
    );
    let mut spliced: serde_json::Value = serde_json::from_slice(&good).unwrap();
    let other: serde_json::Value = serde_json::from_slice(&wider).unwrap();
    spliced["payload"] = other["payload"].clone();
    let spliced = serde_json::to_vec(&spliced).unwrap();
    refused_with(&spliced, "no signature verified");

    // Trust roots that are not the pinned ones.
    let files = ReplicaFiles::new(&world, 0, &good);
    files.write_config(&world, |config| {
        config["trust_roots_sha256"] = serde_json::Value::String("00".repeat(32));
    });
    let said = files.serve_refused();
    assert!(said.contains("load the pinned trust roots"), "{said}");
    assert!(!files.log_was_opened());

    // An access document another account could have replaced.
    let files = ReplicaFiles::new(&world, 0, &good);
    std::fs::set_permissions(
        files.path("access.json"),
        std::os::unix::fs::PermissionsExt::from_mode(0o666),
    )
    .unwrap();
    let said = files.serve_refused();
    assert!(said.contains("open the access document"), "{said}");
    assert!(!files.log_was_opened());
}

#[tokio::test]
async fn outside_the_window_check_start_and_sighup_leave_the_version_floor_alone() {
    let world = World::new();
    let original = world.access(1, &replicas(1), &grants());
    let files = ReplicaFiles::new(&world, 0, &original);
    let reader = MtlsTransport::new(world.client(&auditor(), Some(&pod(1))));
    let now = SystemClock.now();
    let margin = Duration::from_secs(3600);
    for (field, time, reason) in [
        ("not_before", now.plus(margin), "not yet valid"),
        ("not_after", now.minus(margin), "has expired"),
    ] {
        let payload = canonical_bytes_of(&serde_json::json!({
            "version": 9, "deployment": DEPLOYMENT, "replicas": replicas(1),
            "writers": [], "readers": [], "resolvers": [], (field): time,
        }))
        .unwrap();
        let signed = sign_statement(ACCESS_PAYLOAD_TYPE, &payload, &[&world.admin]).unwrap();
        let invalid = canonical_bytes_of(&signed).unwrap();
        let mut process = files.serve();
        let spec = process.spec(&replica_id(0));

        files.write("access.json", &invalid);
        let (ok, _, err) = files.check();
        assert!(!ok && err.contains(reason), "{err}");
        let message = process.reload();
        assert!(
            message.contains("access document not reloaded"),
            "{message}"
        );
        let health = reader.health(&spec, soon()).await.unwrap();
        assert_eq!(health.access_version, 1);
        process.stop();
        let err = files.serve_refused();
        assert!(err.contains(reason), "{err}");

        // Restoring the current file must still be allowed after both refusals.
        files.write("access.json", &original);
        let (ok, _, err) = files.check();
        assert!(ok, "{err}");
    }
    files.write("access.json", &world.access(2, &replicas(1), &grants()));
    files.serve().stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pinned_writer_never_combines_grants_during_a_replica_rotation() {
    let world = World::new();
    let old = world.access(1, &replicas(3), &grants());
    let next = world.access(2, &replicas(3), &grants());
    let old_pin = SignedAccess::load(&old, &world.roots, SystemClock.now()).unwrap();
    let next_pin = SignedAccess::load(&next, &world.roots, SystemClock.now()).unwrap();
    let mut cluster = Cluster::start(world, &old);
    let tokens = cluster.world.node(&token_service());
    let original = cluster
        .writer(&token_service())
        .require_access_document(old_pin.version(), *old_pin.digest());
    let replacement = cluster
        .writer(&token_service())
        .require_access_document(next_pin.version(), *next_pin.digest());

    // These probes deliberately exercise each side of the handover using
    // distinct records. A refused call may still have reached a replica.
    for n in 0..2 {
        cluster.files[n].write("access.json", &next);
        let message = cluster.running[n].as_mut().unwrap().reload();
        assert!(message.contains("access document reloaded"), "{message}");
        assert!(message.contains("access_version=2"), "{message}");
        let (current, other, accepted_id, refused_id) = if n == 0 {
            (&original, &replacement, 1, 2)
        } else {
            (&replacement, &original, 3, 4)
        };
        current
            .append(&cluster.world.mint(&tokens, accepted_id))
            .await
            .unwrap();
        let refused = other
            .append(&cluster.world.mint(&tokens, refused_id))
            .await
            .unwrap_err();
        assert_eq!(refused.reason(), Reason::RecordUnavailable);
    }

    // Neither half of the pin suffices when the two documents coexist.
    let mixed = cluster
        .writer(&token_service())
        .require_access_document(next_pin.version(), *old_pin.digest());
    let refused = mixed
        .append(&cluster.world.mint(&tokens, 5))
        .await
        .unwrap_err();
    assert!(matches!(refused, WalError::NoQuorum { acked: 0, .. }));
}

#[test]
fn a_withdrawn_grant_cannot_be_put_back_with_the_older_document() {
    let world = World::new();
    let with_engine = world.access(4, &replicas(1), &grants());
    // Version 5 withdraws the engine's grant.
    let without_engine = world.access(
        5,
        &replicas(1),
        &WalAccess::new()
            .allow_writer(token_service(), [StatementKind::MintRecord])
            .allow_reader(auditor()),
    );
    let files = ReplicaFiles::new(&world, 0, &with_engine);
    files.serve().stop();
    files.write("access.json", &without_engine);
    files.serve().stop();

    // Whoever can write the replica's files puts version 4 back.
    files.write("access.json", &with_engine);
    let said = files.serve_refused();
    assert!(said.contains("version was refused"), "{said}");
    let (ok, _, check) = files.check();
    assert!(!ok);
    assert!(check.contains("version was refused"), "{check}");

    // Another document that claims version 5 is refused as well.
    files.write("access.json", &world.access(5, &replicas(1), &grants()));
    let said = files.serve_refused();
    assert!(said.contains("version was refused"), "{said}");

    // Version 5 as accepted is a restart.
    files.write("access.json", &without_engine);
    let replica = files.serve();
    // The start line names the version the replica applies.
    assert!(
        replica.start_line().contains("access_version=5"),
        "{}",
        replica.start_line()
    );
    replica.stop();
}

#[test]
fn check_config_and_serve_reject_a_pem_identity_outside_its_validity_window() {
    let world = World::new();
    let files = ReplicaFiles::new(&world, 0, &world.access(1, &replicas(1), &grants()));
    let now = SystemClock.now();
    for (issued, reason) in [
        (
            world.ca.issue_expired(&files.id, None, now).unwrap(),
            "already expired",
        ),
        (
            world.ca.issue_not_yet_valid(&files.id, None, now).unwrap(),
            "not valid yet",
        ),
    ] {
        files.write("tls.crt", issued.cert_chain_pem().as_bytes());
        files.write("tls.key", issued.private_key_pem().as_bytes());
        let (ok, out, err) = files.check();
        assert!(!ok && err.contains(reason), "{out}{err}");
        let said = files.serve_refused();
        assert!(said.contains(reason), "{said}");
        assert!(!files.log_was_opened());
        assert!(!files.path("state/wal-replica-versions.json").exists());
    }
}

#[test]
fn check_config_and_serve_reject_two_names_for_the_same_state_directory() {
    let world = World::new();
    let files = ReplicaFiles::new(&world, 0, &world.access(1, &replicas(1), &grants()));
    files.write_config(&world, |config| {
        config["log_dir"] = serde_json::json!(files.path("state/../state"));
    });
    let reason = "log_dir and state_dir must be different directories";
    let (ok, out, err) = files.check();
    assert!(!ok && err.contains(reason), "{out}{err}");
    let said = files.serve_refused();
    assert!(said.contains(reason), "{said}");
    assert_eq!(std::fs::read_dir(files.path("state")).unwrap().count(), 0);
}

#[test]
fn check_config_records_nothing_and_runs_beside_a_serving_replica() {
    let world = World::new();
    let files = ReplicaFiles::new(&world, 0, &world.access(5, &replicas(1), &grants()));
    let replica = files.serve();

    // A candidate, checked while the replica serves on the same directories.
    files.write("access.json", &world.access(9, &replicas(1), &grants()));
    let (ok, out, err) = files.check();
    assert!(ok, "{err}");
    assert!(
        out.starts_with(&format!(
            "ok: replica {}, access document version 9 sha256:",
            replica_id(0)
        )),
        "{out}"
    );
    replica.stop();

    // Version 9 was only checked. Had the check recorded it, version 6
    // would now be a rollback.
    files.write("access.json", &world.access(6, &replicas(1), &grants()));
    files.serve().stop();
}

#[test]
fn a_second_replica_on_the_same_directories_does_not_start() {
    let world = World::new();
    let files = ReplicaFiles::new(&world, 0, &world.access(1, &replicas(1), &grants()));
    let first = files.serve();
    let said = files.serve_refused();
    assert!(said.contains("open the durable version state"), "{said}");
    first.stop();
}

#[test]
fn a_start_that_fails_after_the_checks_does_not_make_its_document_the_floor() {
    let world = World::new();
    let files = ReplicaFiles::new(&world, 0, &world.access(9, &replicas(1), &grants()));

    // The address is taken: version 9 is validly signed and for this
    // replica, and the replica never serves on it.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut pinned = ReplicaFiles::new(&world, 0, &world.access(9, &replicas(1), &grants()));
    pinned.pin_address(&world, taken.local_addr().unwrap());
    let said = pinned.serve_refused();
    assert!(said.contains("bind the replica endpoint"), "{said}");
    assert!(!pinned.path("state/wal-replica-versions.json").is_file());
    drop(taken);
    // Version 8 is therefore not a rollback for it.
    pinned.write("access.json", &world.access(8, &replicas(1), &grants()));
    pinned.serve().stop();

    // A log directory that other accounts can read is not a private log.
    std::fs::create_dir(files.path("log")).unwrap();
    std::fs::set_permissions(
        files.path("log"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let said = files.serve_refused();
    assert!(said.contains("open the log"), "{said}");
    assert!(!files.path("state/wal-replica-versions.json").is_file());
}

#[test]
fn a_signal_during_a_slow_start_ends_the_process() {
    let world = World::new();
    let files = ReplicaFiles::new(&world, 0, &world.access(1, &replicas(1), &grants()));
    // A Workload API socket that accepts and never answers: the replica
    // waits ten seconds for its identity.
    let agent = std::os::unix::net::UnixListener::bind(files.path("agent.sock")).unwrap();
    files.write_config(&world, |config| {
        config["identity"] = serde_json::json!({
            "workload_api_socket": files.path("agent.sock"),
            "spiffe_id": replica_id(0).as_str(),
            "spire_agent_uid": rustix::process::geteuid().as_raw(),
        });
    });
    let started = std::time::Instant::now();
    let process = files.spawn_serve();
    std::thread::sleep(Duration::from_millis(500));
    let (ok, said) = process.terminate();
    assert!(!ok, "{said}");
    assert!(
        said.contains("terminated before the replica was listening"),
        "{said}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the signal waited for the start: {:?}",
        started.elapsed()
    );
    assert!(!files.log_was_opened());
    drop(agent);
}

#[test]
fn a_workload_api_identity_without_the_agents_account_is_refused() {
    let world = World::new();
    let files = ReplicaFiles::new(&world, 0, &world.access(1, &replicas(1), &grants()));
    for identity in [
        // No account: whoever binds the path would be the agent.
        serde_json::json!({
            "workload_api_socket": files.path("agent.sock"),
            "spiffe_id": replica_id(0).as_str(),
        }),
        // A group alone does not name one.
        serde_json::json!({
            "workload_api_socket": files.path("agent.sock"),
            "spiffe_id": replica_id(0).as_str(),
            "spire_agent_gid": 0,
        }),
    ] {
        files.write_config(&world, |config| config["identity"] = identity);
        let said = files.serve_refused();
        assert!(said.contains("spire_agent_uid is required"), "{said}");
    }
    // Members of both forms are neither form.
    files.write_config(&world, |config| {
        config["identity"]["workload_api_socket"] = serde_json::json!(files.path("agent.sock"));
    });
    let said = files.serve_refused();
    assert!(said.contains("parse the configuration"), "{said}");
}
