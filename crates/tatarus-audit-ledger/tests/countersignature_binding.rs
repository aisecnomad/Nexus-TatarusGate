//! The Audit Ledger's countersignature binds the node checkpoint, the node signature, the arrival
//! time, the late-arrival mark and the signing instant, and the verifying ledger root is chosen
//! by the signed instant, never by an unsigned field of the stored record (`OBS-075`, `OBS-085`,
//! ledger finding `CC-SWARM-007`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use common::{AuditTestWorld, DOMAIN, T0, default_pod_uid, sample_receipt_body};
use tatarus_audit_ledger::{
    AuditLedger, CHECKPOINT_SCHEMA, CheckpointPayload, CheckpointStatus, CountersignedCheckpoint,
    LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE, LEDGER_COUNTERSIGNATURE_SCHEMA,
    LedgerCountersignaturePayload, LedgerError, MAX_RECEIPT_CLOCK_SKEW, MerkleTree, NodeInstanceId,
    SignedCheckpoint, SignedReceipt,
};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{KeyCustody, SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::{KeyManager, RootKeyClass, SigningKey, sha256};
use tatarus_trust::{TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument, payload_type};

/// Two receipts, then a checkpoint over them signed at `T0 + 3 s` and received at `received_at`.
struct Submitted {
    node: SpiffeId,
    key: SigningKey,
    instance: NodeInstanceId,
    record: CountersignedCheckpoint,
}

const SIGNED_AT: UnixMillis = UnixMillis(T0.0 + 3_000);

fn submit_checkpoint(
    world: &AuditTestWorld,
    ledger: &mut AuditLedger,
    sa_name: &str,
    received_at: UnixMillis,
) -> Submitted {
    let (node, key, enrolled) = world.enrol_node(sa_name, T0);
    ledger
        .register_node_chain(enrolled.chain, &world.roots, T0)
        .unwrap();

    let (r1, link1) = SignedReceipt::sign(
        sample_receipt_body(&node, 1, T0.plus(Duration::from_secs(1)), None, None),
        None,
        &key,
    )
    .unwrap();
    let (r2, link2) = SignedReceipt::sign(
        sample_receipt_body(&node, 2, T0.plus(Duration::from_secs(2)), None, None),
        Some(link1),
        &key,
    )
    .unwrap();
    ledger
        .append_receipt(&r1, &world.roots, T0.plus(Duration::from_secs(1)))
        .unwrap();
    ledger
        .append_receipt(&r2, &world.roots, T0.plus(Duration::from_secs(2)))
        .unwrap();

    let mut tree = MerkleTree::new();
    tree.push_leaf(&r1.envelope.payload);
    tree.push_leaf(&r2.envelope.payload);
    let checkpoint = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 1,
            tree_size: 2,
            merkle_root: tree.root(),
            last_receipt_link_hash: Some(link2),
            signed_at: SIGNED_AT,
        },
        &key,
    )
    .unwrap();
    let record = ledger
        .submit_checkpoint(&checkpoint, &world.roots, &world.km, received_at)
        .unwrap();
    let instance = NodeInstanceId {
        node_id: node.clone(),
        pod_uid: Some(default_pod_uid()),
    };
    Submitted {
        node,
        key,
        instance,
        record,
    }
}

fn countersignature_body(record: &CountersignedCheckpoint) -> LedgerCountersignaturePayload {
    let CheckpointStatus::Countersigned {
        ledger_countersignature,
        ..
    } = &record.status
    else {
        panic!(
            "expected a countersigned checkpoint, got {:?}",
            record.status
        );
    };
    assert_eq!(
        ledger_countersignature.payload_type,
        LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE
    );
    parse_as(&ledger_countersignature.payload, &Limits::DEFAULT).unwrap()
}

/// Pinned roots in which the `LedgerCheckpoint` root went out of force at `ledger_root_not_after`.
fn roots_with_ledger_root_retired_at(
    world: &AuditTestWorld,
    ledger_root_not_after: UnixMillis,
) -> TrustRoots {
    let days_100 = Duration::from_secs(100 * 24 * 60 * 60);
    let roots: Vec<TrustRoot> = RootKeyClass::ALL
        .into_iter()
        .map(|class| TrustRoot {
            class,
            key: world.km.root_public_key(class).unwrap(),
            not_before: T0,
            not_after: if class == RootKeyClass::LedgerCheckpoint {
                ledger_root_not_after
            } else {
                T0.plus(days_100)
            },
        })
        .collect();
    let doc = TrustRootsDocument {
        schema: TRUST_ROOTS_SCHEMA.to_owned(),
        version: 2,
        trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
        custody: KeyCustody::Hardware,
        roots,
        signers: Vec::new(),
    };
    let bytes = canonical_bytes_of(&doc).unwrap();
    TrustRoots::load(&bytes, &sha256(&bytes)).unwrap()
}

fn is_countersignature_error(result: Result<(), LedgerError>, needle: &str) -> bool {
    match result {
        Err(LedgerError::InvalidCountersignature(message)) => {
            assert!(
                message.contains(needle),
                "{message} does not mention {needle}"
            );
            true
        }
        other => panic!("expected InvalidCountersignature({needle}), got {other:?}"),
    }
}

#[test]
fn the_countersignature_names_the_checkpoint_the_node_signature_and_the_arrival_evidence() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let received_at = SIGNED_AT;
    let s = submit_checkpoint(&world, &mut ledger, "gateway-a", received_at);

    s.record
        .verify_signatures(&s.key.public_key(), &world.roots)
        .unwrap();
    ledger
        .verify_stored_checkpoint(&s.instance, 1, &world.roots)
        .unwrap();

    let body = countersignature_body(&s.record);
    assert_eq!(body.schema, LEDGER_COUNTERSIGNATURE_SCHEMA);
    assert_eq!(body.ledger_id, world.ledger_id);
    assert_eq!(
        body.ledger_key_id,
        world
            .km
            .root_public_key(RootKeyClass::LedgerCheckpoint)
            .unwrap()
            .key_id()
    );
    let canonical = canonical_bytes_of(&s.record.payload).unwrap();
    assert_eq!(body.node_payload_digest, sha256(&canonical));
    let node_signature = &s.record.node_envelope.signatures[0];
    assert_eq!(body.node_key_id, node_signature.keyid);
    assert_eq!(body.node_signature_digest, sha256(&node_signature.sig));
    assert_eq!(body.received_at, received_at);
    assert!(!body.arrived_late);
    assert_eq!(body.countersigned_at, received_at);
    assert_eq!(s.record.received_at, received_at);
    assert!(matches!(
        s.record.status,
        CheckpointStatus::Countersigned { countersigned_at, .. } if countersigned_at == received_at
    ));
}

#[test]
fn rewriting_the_arrival_evidence_on_a_stored_record_no_longer_verifies() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let s = submit_checkpoint(&world, &mut ledger, "gateway-a", SIGNED_AT);
    let node_key = s.key.public_key();

    // A storage administrator or evidence-pack holder moves the arrival earlier.
    let mut moved = s.record.clone();
    moved.received_at = UnixMillis(0);
    assert!(is_countersignature_error(
        moved.verify_signatures(&node_key, &world.roots),
        "received_at",
    ));

    // The `OBS-085` late-arrival mark is flipped.
    let mut unmarked = s.record.clone();
    unmarked.arrived_late = !unmarked.arrived_late;
    assert!(is_countersignature_error(
        unmarked.verify_signatures(&node_key, &world.roots),
        "arrived_late",
    ));

    // The record's unsigned `countersigned_at` is moved while the signed body keeps the truth.
    let mut redated = s.record.clone();
    if let CheckpointStatus::Countersigned {
        countersigned_at, ..
    } = &mut redated.status
    {
        *countersigned_at = countersigned_at.plus(Duration::from_secs(1));
    }
    assert!(is_countersignature_error(
        redated.verify_signatures(&node_key, &world.roots),
        "countersigned_at",
    ));

    // The untouched record still verifies: the checks above refused the edits, not the record.
    s.record.verify_signatures(&node_key, &world.roots).unwrap();
}

#[test]
fn the_ledger_root_is_judged_at_the_signed_instant_not_at_an_instant_the_holder_writes() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let s = submit_checkpoint(&world, &mut ledger, "gateway-a", SIGNED_AT);
    let node_key = s.key.public_key();

    // In this deployment's pinned roots the `LedgerCheckpoint` root went out of force one second
    // before the ledger signed. An honest verifier refuses the countersignature.
    let retired =
        roots_with_ledger_root_retired_at(&world, SIGNED_AT.minus(Duration::from_secs(1)));
    assert!(is_countersignature_error(
        s.record.verify_signatures(&node_key, &retired),
        "not in force",
    ));

    // Backdating the record's `countersigned_at` and `received_at` into the root's window used
    // to make the verifier consult the retired root and accept. The signed body still says when
    // the ledger signed, so the backdated record is refused too.
    let mut backdated = s.record.clone();
    backdated.received_at = T0;
    if let CheckpointStatus::Countersigned {
        countersigned_at, ..
    } = &mut backdated.status
    {
        *countersigned_at = T0;
    }
    assert!(matches!(
        backdated.verify_signatures(&node_key, &retired),
        Err(LedgerError::InvalidCountersignature(_))
    ));
    assert!(matches!(
        backdated.verify_signatures(&node_key, &world.roots),
        Err(LedgerError::InvalidCountersignature(_))
    ));
}

#[test]
fn a_deferred_countersignature_verifies_and_is_never_dated_before_the_arrival_it_attests() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    world.km.set_unavailable(true);
    let received_at = SIGNED_AT.plus(Duration::from_secs(25));
    let s = submit_checkpoint(&world, &mut ledger, "gateway-a", received_at);
    assert_eq!(s.record.status, CheckpointStatus::PendingCountersignature);
    assert!(s.record.arrived_late);
    world.km.set_unavailable(false);

    // The ledger's clock reads earlier than the recorded arrival: refuse rather than sign a
    // statement that could never verify.
    let too_early = received_at.minus(Duration::from_secs(1));
    assert!(matches!(
        ledger.countersign_pending_checkpoints(&world.km, too_early),
        Err(LedgerError::InvalidCountersignature(_))
    ));
    assert_eq!(
        ledger.checkpoints_for_instance(&s.instance)[0].status,
        CheckpointStatus::PendingCountersignature
    );

    // Deferred countersigning well after arrival is the normal recovery from a Key Manager
    // outage; it verifies, and the body keeps the original arrival and late mark.
    let later = received_at.plus(Duration::from_secs(600));
    assert_eq!(
        ledger
            .countersign_pending_checkpoints(&world.km, later)
            .unwrap(),
        1
    );
    let record = &ledger.checkpoints_for_instance(&s.instance)[0];
    record
        .verify_signatures(&s.key.public_key(), &world.roots)
        .unwrap();
    let body = countersignature_body(record);
    assert_eq!(body.received_at, received_at);
    assert!(body.arrived_late);
    assert_eq!(body.countersigned_at, later);
    assert!(s.node == record.payload.node_id);
    assert!(SIGNED_AT <= body.received_at.plus(MAX_RECEIPT_CLOCK_SKEW));
}

#[test]
fn a_countersignature_made_for_another_checkpoint_or_node_is_refused() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let a = submit_checkpoint(&world, &mut ledger, "gateway-a", SIGNED_AT);
    let b = submit_checkpoint(&world, &mut ledger, "gateway-b", SIGNED_AT);

    // Both are honest and verify under their own node keys.
    a.record
        .verify_signatures(&a.key.public_key(), &world.roots)
        .unwrap();
    b.record
        .verify_signatures(&b.key.public_key(), &world.roots)
        .unwrap();

    // Node A's record carrying node B's countersignature: same ledger root, same arrival time,
    // but the body names B's checkpoint and B's signature.
    let mut swapped = a.record.clone();
    swapped.status = b.record.status.clone();
    assert!(is_countersignature_error(
        swapped.verify_signatures(&a.key.public_key(), &world.roots),
        "different checkpoint payload",
    ));

    // A node checkpoint envelope presented as the ledger's countersignature is a different kind.
    let mut cross_typed = a.record.clone();
    cross_typed.status = CheckpointStatus::Countersigned {
        ledger_countersignature: a.record.node_envelope.clone(),
        countersigned_at: SIGNED_AT,
    };
    assert_eq!(
        cross_typed.verify_signatures(&a.key.public_key(), &world.roots),
        Err(LedgerError::WrongPayloadType)
    );
}

#[test]
fn the_record_survives_json_and_its_arrival_evidence_cannot_be_edited_in_transit() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let s = submit_checkpoint(&world, &mut ledger, "gateway-a", SIGNED_AT);

    let json = serde_json::to_value(&s.record).unwrap();
    let round_tripped: CountersignedCheckpoint = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(round_tripped, s.record);
    round_tripped
        .verify_signatures(&s.key.public_key(), &world.roots)
        .unwrap();

    let mut edited = json;
    edited["received_at"] = serde_json::Value::from(T0.0);
    let edited: CountersignedCheckpoint = serde_json::from_value(edited).unwrap();
    assert!(is_countersignature_error(
        edited.verify_signatures(&s.key.public_key(), &world.roots),
        "received_at",
    ));
}

#[test]
fn the_countersignature_payload_type_is_a_kind_of_its_own() {
    let kind = LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE
        .strip_prefix("application/vnd.tatarusgate.")
        .and_then(|rest| rest.strip_suffix(".v1+json"))
        .unwrap();
    assert!(kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
    assert!(
        !payload_type::ALL.contains(&LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE),
        "the ledger's statement must not reuse a registered kind"
    );
    assert_ne!(
        LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE,
        payload_type::CHECKPOINT
    );
}
