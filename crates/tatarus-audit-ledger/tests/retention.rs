//! Recovery from independent files after confirmed and interrupted hold updates.
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use common::{AuditTestWorld, T0, default_pod_uid, sample_receipt_body};
use tatarus_audit_ledger::{
    AuditLedger, CHECKPOINT_SCHEMA, CheckpointPayload, CheckpointStatus, MerkleTree,
    NodeInstanceId, SignedCheckpoint, SignedReceipt,
    archive::{
        Archive, Purge, RecordKind, Refused, Replica, Retention,
        custody::{READ_TYPE, ReadReceipt, ReaderGrant, Request},
        holds::{Action, Journal, ORDER_TYPE, Order, Reviewer, Targets},
    },
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Namespace, OperationId, PersonId, Sha256Digest, Subject, Txn, UnixMillis};
use tatarus_crypto::{
    Secret, SignatureAlgorithm, Signer, SigningKey, aead::SealingKey, dsse, sha256,
};

fn tenant() -> Namespace {
    Namespace::parse("finance").unwrap()
}
fn key() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap()
}
fn custody() -> SealingKey {
    SealingKey::new(&Secret::random().unwrap()).unwrap()
}
fn after(days: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(days.saturating_mul(86400)))
}
fn roster(a: &SigningKey, b: &SigningKey) -> Vec<Reviewer> {
    [("person:alice", a), ("person:bob", b)]
        .into_iter()
        .map(|(name, k)| Reviewer {
            tenant: tenant(),
            person: PersonId::parse(name).unwrap(),
            key: k.public_key(),
            from: T0,
            until: after(500),
        })
        .collect()
}
fn sign(order: &Order, signers: &[&dyn Signer]) -> Vec<u8> {
    let body = canonical_bytes_of(order).unwrap();
    canonical_bytes_of(&dsse::sign(ORDER_TYPE, &body, signers).unwrap()).unwrap()
}
fn placement() -> Order {
    Order {
        tenant: tenant(),
        case: OperationId::from_random([1; 16]),
        action: Action::Place,
        targets: Targets {
            subjects: BTreeSet::from([Subject::parse("usr_0123456789abcdef").unwrap()]),
            trees: BTreeSet::from([Txn::from_random([2; 16])]),
        },
        previous: None,
        issued_at: after(1),
    }
}

#[test]
fn replay_checks_roster_order_exact_targets_and_ambiguous_commit() {
    let (a, b, c) = (key(), key(), key());
    let sealing = custody();
    assert!(Journal::replay(tenant(), vec![], &sealing, None, T0, []).is_err());
    assert!(
        Journal::replay(
            Namespace::parse("ops").unwrap(),
            roster(&a, &b),
            &sealing,
            None,
            T0,
            []
        )
        .is_err()
    );
    let mut reviewers = roster(&a, &b);
    reviewers.push(Reviewer {
        tenant: tenant(),
        person: PersonId::parse("person:alice").unwrap(),
        key: c.public_key(),
        from: T0,
        until: after(100),
    });
    let mut journal = Journal::replay(tenant(), reviewers, &sealing, None, T0, []).unwrap();
    let order = placement();
    let placement_proof = sign(&order, &[&a]);
    let mut foreign = order.clone();
    foreign.tenant = Namespace::parse("operations").unwrap();
    let mut empty = order.clone();
    empty.targets.subjects.clear();
    empty.targets.trees.clear();
    let mut wrote = false;
    for message in [
        sign(&order, &[&key()]),
        sign(&foreign, &[&a, &b]),
        sign(&empty, &[&a, &b]),
        vec![0],
    ] {
        assert!(
            journal
                .apply(&message, after(1), |_, _, _| {
                    wrote = true;
                    Ok(())
                })
                .is_err()
        );
    }
    assert!(!wrote);
    assert!(
        journal
            .apply(&placement_proof, after(2), |_, _, _| Ok(()))
            .is_err()
    );
    let mut frames = Vec::new();
    let first = journal
        .apply(&placement_proof, after(1), |prev, bytes, digest| {
            assert_eq!(prev, None);
            assert_eq!(sha256(bytes), digest);
            frames.push(bytes.to_vec());
            Ok(())
        })
        .unwrap();
    assert!(
        journal
            .apply(&placement_proof, after(1), |_, _, _| Ok(()))
            .is_err()
    );
    assert!(journal.current(None, after(1)).is_err());
    let mut lift = Order {
        action: Action::Lift,
        previous: Some(first),
        issued_at: after(2),
        ..order
    };
    lift.targets.trees.clear();
    assert!(
        journal
            .apply(&sign(&lift, &[&a, &b]), after(2), |_, _, _| Ok(()))
            .is_err()
    );
    lift.targets = placement().targets;
    for invalid in [
        sign(&lift, &[&a]),
        sign(&lift, &[&a, &c]),
        sign(&lift, &[&a, &key()]),
    ] {
        assert!(
            journal
                .apply(&invalid, after(2), |_, _, _| {
                    wrote = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!wrote);
        assert!(journal.current(Some(first), after(2)).is_ok());
    }
    let mut actual_head = None;
    assert!(
        journal
            .apply(&sign(&lift, &[&a, &b]), after(2), |prev, bytes, digest| {
                assert_eq!(prev, Some(first));
                frames.push(bytes.to_vec());
                actual_head = Some(digest);
                Err(Refused)
            })
            .is_err()
    );
    assert!(journal.current(Some(first), after(3)).is_err());
    assert!(journal.current(actual_head, after(3)).is_err());
    assert_eq!(frames.len(), 2);
    let reload = |high_water| {
        Journal::replay(
            tenant(),
            roster(&a, &b),
            &sealing,
            actual_head,
            high_water,
            frames.iter().map(Vec::as_slice),
        )
    };
    let mut loaded = reload(T0).unwrap();
    assert!(loaded.current(actual_head, after(1)).is_err());
    assert!(loaded.current(actual_head, after(3)).is_ok());
    assert!(loaded.current(actual_head, after(2)).is_err());
    let mut restarted = reload(after(3)).unwrap();
    let next = Order {
        case: OperationId::from_random([3; 16]),
        previous: actual_head,
        issued_at: after(2),
        ..placement()
    };
    assert!(
        restarted
            .apply(&sign(&next, &[&a]), after(2), |_, _, _| {
                wrote = true;
                Ok(())
            })
            .is_err()
    );
    assert!(!wrote);
    for bad in [
        frames.iter().take(1).collect::<Vec<_>>(),
        frames.iter().rev().collect(),
    ] {
        assert!(
            Journal::replay(
                tenant(),
                roster(&a, &b),
                &sealing,
                actual_head,
                T0,
                bad.into_iter().map(Vec::as_slice)
            )
            .is_err()
        );
    }
    let mut altered = frames.clone();
    altered.last_mut().unwrap().push(0);
    assert!(
        Journal::replay(
            tenant(),
            roster(&a, &b),
            &sealing,
            actual_head,
            T0,
            altered.iter().map(Vec::as_slice)
        )
        .is_err()
    );
}

// Simulate one atomic storage transaction under exclusive access. Check
// every precondition before mutating any member of the live inventory.
fn remove_batch(
    live: &mut BTreeMap<u64, Vec<u8>>,
    head: Sha256Digest,
    checkpoint: Sha256Digest,
    purge: Purge<'_>,
) -> Result<(), Refused> {
    if purge.tenant != &tenant()
        || purge.checkpoint != checkpoint
        || purge.hold_head != Some(head)
        || purge
            .expired
            .iter()
            .any(|(seq, digest)| live.get(seq).map(|v| sha256(v)) != Some(*digest))
    {
        return Err(Refused);
    }
    live.retain(|seq, _| !purge.expired.contains_key(seq));
    Ok(())
}

#[test]
fn recovery_requires_a_complete_authenticated_inventory_and_current_holds() {
    let world = AuditTestWorld::new();
    let mut ledger = AuditLedger::new(world.ledger_id.clone());
    let (node, signer, enrolled) = world.enrol_node("receipts", T0);
    ledger
        .register_node_chain(enrolled.chain, &world.roots, T0)
        .unwrap();
    let mut merkle = MerkleTree::new();
    let mut previous = None;
    let other = Subject::parse("usr_9999999999999999").unwrap();
    let recorded = T0.plus(Duration::from_secs(1));
    for seq in 1_u8..=3 {
        let mut body = sample_receipt_body(&node, u64::from(seq), recorded, None, None);
        if seq != 1 {
            body.sub = other.clone();
        }
        body.txn = Txn::from_random([seq; 16]);
        let (signed, link) = SignedReceipt::sign(body, previous, &signer).unwrap();
        ledger
            .append_receipt(&signed, &world.roots, recorded)
            .unwrap();
        merkle.push_leaf(&signed.envelope.payload);
        previous = Some(link);
    }
    let signed_at = T0.plus(Duration::from_secs(3));
    let checkpoint = SignedCheckpoint::sign(
        CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: node.clone(),
            pod_uid: Some(default_pod_uid()),
            checkpoint_seq: 1,
            tree_size: 3,
            merkle_root: merkle.root(),
            last_receipt_link_hash: previous,
            signed_at,
        },
        &signer,
    )
    .unwrap();
    let cp = ledger
        .submit_checkpoint(&checkpoint, &world.roots, &world.km, signed_at)
        .unwrap();
    let replica = Replica {
        tenant: tenant(),
        instance: NodeInstanceId {
            node_id: node,
            pod_uid: Some(default_pod_uid()),
        },
        key: signer.public_key(),
    };
    let archive_key = custody();
    let bind = |cp| Archive::bind(&replica, cp, &world.roots, &archive_key);
    let mut unverified = cp.clone();
    unverified.status = CheckpointStatus::PendingCountersignature;
    assert!(bind(&unverified).is_err());
    let mut changed = cp.clone();
    changed.payload.merkle_root = sha256(b"other");
    assert!(bind(&changed).is_err());
    let archive = bind(&cp).unwrap();
    let (a, b) = (key(), key());
    let sealing = custody();
    let alias = key();
    let mut reviewers = roster(&a, &b);
    reviewers.push(Reviewer {
        tenant: tenant(),
        person: PersonId::parse("person:Alice").unwrap(),
        key: alias.public_key(),
        from: T0,
        until: after(500),
    });
    let mut journal = Journal::replay(tenant(), reviewers, &sealing, None, T0, []).unwrap();
    let expected = BTreeSet::from([1, 2, 3]);
    let files = tempfile::tempdir().unwrap();
    let current = journal.current(None, signed_at).unwrap();
    for &seq in &expected {
        let bytes = archive.backup(&ledger, seq, &current).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("usr_"));
        std::fs::write(files.path().join(seq.to_string()), bytes).unwrap();
    }
    drop(ledger);
    let objects: BTreeMap<u64, Vec<u8>> = expected
        .iter()
        .map(|seq| {
            (
                *seq,
                std::fs::read(files.path().join(seq.to_string())).unwrap(),
            )
        })
        .collect();
    let recovered = archive.recover(&expected, &objects, &current).unwrap();
    assert_eq!(recovered.receipts.len(), 3);
    let mut missing = objects.clone();
    missing.remove(&3);
    assert!(archive.recover(&expected, &missing, &current).is_err());
    let mut altered = objects.clone();
    altered.get_mut(&2).unwrap().push(0);
    assert!(archive.recover(&expected, &altered, &current).is_err());
    let mut swapped = objects.clone();
    swapped.insert(2, objects.get(&1).unwrap().clone());
    assert!(archive.recover(&expected, &swapped, &current).is_err());
    let wrong_key = custody();
    assert!(
        Archive::bind(&replica, &cp, &world.roots, &wrong_key)
            .unwrap()
            .recover(&expected, &objects, &current)
            .is_err()
    );
    // Reads can advance expiry even when no hold has ever been placed.
    let expires = recorded.plus(Duration::from_secs(400 * 86400));
    let mut no_holds = Journal::replay(tenant(), roster(&a, &b), &sealing, None, T0, []).unwrap();
    let expired = no_holds.current(None, expires).unwrap();
    assert_eq!(
        archive
            .recover(&expected, &objects, &expired)
            .unwrap()
            .expired,
        expected
    );
    let mut restarted =
        Journal::replay(tenant(), roster(&a, &b), &sealing, None, expires, []).unwrap();
    let earlier = expires.minus(Duration::from_millis(1));
    let recovery = restarted
        .current(None, earlier)
        .and_then(|view| archive.recover(&expected, &objects, &view));
    assert!(
        recovery.is_err(),
        "clock rollback restored expired receipts"
    );
    assert!(restarted.current(None, expires).is_ok());

    let order = placement();
    let mut frames = Vec::new();
    let mut persist = |_: Option<Sha256Digest>, frame: &[u8], _: Sha256Digest| {
        frames.push(frame.to_vec());
        Ok(())
    };
    let first = journal
        .apply(&sign(&order, &[&a]), after(1), &mut persist)
        .unwrap();
    let second = Order {
        case: OperationId::from_random([2; 16]),
        previous: Some(first),
        targets: Targets {
            subjects: order.targets.subjects.clone(),
            trees: BTreeSet::new(),
        },
        ..order.clone()
    };
    let head = journal
        .apply(&sign(&second, &[&a]), after(1), &mut persist)
        .unwrap();
    let early = journal.current(Some(head), after(31)).unwrap();
    assert_eq!(
        early
            .classify(
                &tenant(),
                RecordKind::RequestLog,
                recorded,
                &other,
                &Txn::from_random([3; 16])
            )
            .unwrap(),
        Retention::Expired
    );
    assert_eq!(
        early
            .classify(
                &tenant(),
                RecordKind::Approval,
                recorded,
                &other,
                &Txn::from_random([3; 16])
            )
            .unwrap(),
        Retention::Current
    );
    let prior = journal
        .current(Some(head), expires.minus(Duration::from_millis(1)))
        .unwrap();
    assert_eq!(
        archive
            .recover(&expected, &objects, &prior)
            .unwrap()
            .receipts
            .len(),
        3
    );
    let mut called = false;
    assert_eq!(
        archive
            .sweep(&expected, &objects, &prior, |_| {
                called = true;
                Ok(())
            })
            .unwrap(),
        0
    );
    let current = journal.current(Some(head), expires).unwrap();
    assert!(
        archive
            .sweep(&expected, &altered, &current, |_| {
                called = true;
                Ok(())
            })
            .is_err()
    );
    assert!(!called);
    let found = archive.recover(&expected, &objects, &current).unwrap();
    assert!(found.receipts.is_empty());
    assert_eq!(found.held, BTreeSet::from([1, 2]));
    assert_eq!(found.expired, BTreeSet::from([3]));
    let close = Order {
        action: Action::Lift,
        previous: Some(head),
        issued_at: after(401),
        ..order
    };
    // A refused lift leaves both protected records in the live inventory.
    assert!(
        journal
            .apply(&sign(&close, &[&a]), after(401), &mut persist)
            .is_err()
    );
    let current = journal.current(Some(head), after(401)).unwrap();
    let mut live = objects.clone();
    let anchor = sha256(&canonical_bytes_of(&cp).unwrap());
    assert!(
        archive
            .sweep(&expected, &objects, &current, |batch| {
                remove_batch(&mut live, sha256(b"newer hold"), anchor, batch)
            })
            .is_err()
    );
    assert_eq!(live, objects);
    assert_eq!(
        archive
            .sweep(&expected, &objects, &current, |batch| {
                remove_batch(&mut live, head, anchor, batch)
            })
            .unwrap(),
        1
    );
    assert_eq!(live.keys().copied().collect::<Vec<_>>(), [1, 2]);
    // Ordinary recovery has withheld the data. Read the held object only
    // under a separately enrolled key for the second, subject-only case.
    let reader = key();
    let grant = ReaderGrant {
        id: OperationId::from_random([23; 16]),
        person: PersonId::parse("person:reader").unwrap(),
        key: reader.public_key(),
        tenant: tenant(),
        case: second.case.clone(),
        from: after(400),
        until: after(410),
    };
    let request = Request {
        operation: OperationId::from_random([24; 16]),
        grant: grant.id.clone(),
        person: grant.person.clone(),
        tenant: tenant(),
        case: grant.case.clone(),
        head,
        checkpoint: anchor,
        sequence: 1,
        issued_at: after(401),
    };
    let sign_read = |request: &Request, signer: &SigningKey| {
        let bytes = canonical_bytes_of(request).unwrap();
        canonical_bytes_of(&dsse::sign(READ_TYPE, &bytes, &[signer]).unwrap()).unwrap()
    };
    let signed = sign_read(&request, &reader);
    let mut submitted = false;
    let mut store_read = |_: &ReadReceipt| {
        submitted = true;
        Ok(())
    };
    for (seq, msg) in [
        (1, sign_read(&request, &a)),
        (
            1,
            sign_read(
                &Request {
                    tenant: Namespace::parse("other").unwrap(),
                    ..request.clone()
                },
                &reader,
            ),
        ),
        (
            1,
            sign_read(
                &Request {
                    issued_at: after(400),
                    ..request.clone()
                },
                &reader,
            ),
        ),
        (
            1,
            sign_read(
                &Request {
                    checkpoint: sha256(b"another checkpoint"),
                    ..request.clone()
                },
                &reader,
            ),
        ),
        (2, signed.clone()),
        (
            2,
            sign_read(
                &Request {
                    sequence: 2,
                    ..request.clone()
                },
                &reader,
            ),
        ),
        (
            3,
            sign_read(
                &Request {
                    sequence: 3,
                    ..request.clone()
                },
                &reader,
            ),
        ),
    ] {
        assert!(
            archive
                .read_held(
                    &msg,
                    objects.get(&seq).unwrap(),
                    &grant,
                    &current,
                    &mut store_read
                )
                .is_err()
        );
    }
    assert!(!submitted);
    let first_object = live.get(&1).unwrap();
    assert!(
        archive
            .read_held(&signed, first_object, &grant, &current, |_| Err(Refused))
            .is_err()
    );
    let mut seen = BTreeSet::new();
    let mut store_read = |event: &ReadReceipt| {
        assert_eq!(event.at, after(401));
        assert_eq!(event.request.head, head);
        assert_eq!(event.evidence, sha256(&signed));
        assert_eq!(
            event.receipt_hash,
            recovered.receipts.get(&1).unwrap().receipt_hash
        );
        seen.insert(event.request.operation.clone())
            .then_some(())
            .ok_or(Refused)
    };
    let held = archive
        .read_held(&signed, first_object, &grant, &current, &mut store_read)
        .unwrap();
    assert_eq!(held.body.seq, 1);
    assert!(
        archive
            .read_held(&signed, first_object, &grant, &current, &mut store_read)
            .is_err()
    );
    assert_eq!(seen.len(), 1);

    // A second key for the same person cannot release the case.
    let refused = journal.apply(&sign(&close, &[&a, &alias]), after(401), |_, _, _| {
        called = true;
        Ok(())
    });
    assert!(!called);
    assert!(refused.is_err());
    assert!(journal.current(Some(head), after(401)).is_ok());

    let head = journal
        .apply(&sign(&close, &[&a, &b]), after(401), &mut persist)
        .unwrap();
    let current = journal.current(Some(head), after(401)).unwrap();
    let found = archive.recover(&expected, &objects, &current).unwrap();
    assert_eq!(found.held, BTreeSet::from([1]));
    // Approvals over the former head are stale even when the second hold remains.
    assert!(
        archive
            .read_held(&signed, first_object, &grant, &current, |_| Ok(()))
            .is_err()
    );
    assert_eq!(found.expired, BTreeSet::from([2, 3]));
    let snapshot = live.clone();
    assert_eq!(
        archive
            .sweep(&BTreeSet::from([1, 2]), &snapshot, &current, |batch| {
                remove_batch(&mut live, head, anchor, batch)
            })
            .unwrap(),
        1
    );
    assert_eq!(live.keys().copied().collect::<Vec<_>>(), [1]);
    let close = Order {
        action: Action::Lift,
        previous: Some(head),
        issued_at: after(402),
        ..second
    };
    let head = journal
        .apply(&sign(&close, &[&a, &b]), after(402), &mut persist)
        .unwrap();
    let mut restored = Journal::replay(
        tenant(),
        roster(&a, &b),
        &sealing,
        Some(head),
        after(403),
        frames.iter().map(Vec::as_slice),
    )
    .unwrap();
    assert!(restored.current(Some(head), after(402)).is_err());
    let found = archive
        .recover(
            &expected,
            &objects,
            &restored.current(Some(head), after(403)).unwrap(),
        )
        .unwrap();
    assert_eq!(found.expired, expected);
    assert!(found.receipts.is_empty() && found.held.is_empty());
    let snapshot = live.clone();
    let current = restored.current(Some(head), after(403)).unwrap();
    assert_eq!(
        archive
            .sweep(&BTreeSet::from([1]), &snapshot, &current, |batch| {
                remove_batch(&mut live, head, anchor, batch)
            })
            .unwrap(),
        1
    );
    assert!(live.is_empty());
    assert!(restored.current(Some(head), after(3)).is_err());
}
