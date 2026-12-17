//! A mint whose record could not be made durable is taken back as far as it can be exactly.
//!
//! A token goes out only after its record is on the Receipt WAL. When the record cannot be
//! written the token is dropped, and the state its mint committed would otherwise stay behind:
//! a root's tree, with the pod bound to it, would refuse that pod's next root for the life of
//! the process, and a renewal would refuse the next renewal of the token it replaced. A root
//! and a renewal were secret until then, so nothing can have been built on them and they are
//! taken back whole; an exchange may have been built on, and is not.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::time::Duration;

use support::{
    Phase1World, T0, catalog_with_self_grant, cnf_for, edge_peer, name, pod, scopes, service_root,
    spiffe, tls_peer,
};
use tatarus_core::Subject;
use tatarus_registry::StateIsolation;
use tatarus_token_service::{
    ExchangeCaller, ExchangeRequest, MintError, MintedToken, PodBindingChange, PodBindingConflict,
    PodBindingRecord, PodHeldFor, RenewalRequest, RevocationSet, RootMintRequest, StoreSize,
    TokenService, Withdrawn,
};

const LATER: Duration = Duration::from_secs(5);

/// A root for the planner, which declares one tree for each pod, toward the specialist.
fn planner_root(
    world: &Phase1World,
    svc: &mut TokenService,
    pod_number: u32,
) -> Result<MintedToken, MintError> {
    support::mint_root(
        svc,
        world,
        service_root(
            world,
            "planner-agent",
            &pod(pod_number),
            cnf_for(b"planner"),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &RevocationSet::new(),
        T0,
    )
}

fn renew(
    world: &Phase1World,
    svc: &mut TokenService,
    token: &MintedToken,
) -> Result<MintedToken, MintError> {
    svc.renew(
        RenewalRequest {
            current_token: token.compact_jws.clone(),
            target_backend: name("specialist-agent"),
            caller: edge_peer(world),
        },
        &world.roots,
        &RevocationSet::new(),
        T0.plus(LATER),
    )
}

/// The specialist exchanges `token` toward the payments backend.
fn exchange(
    world: &Phase1World,
    svc: &mut TokenService,
    token: &MintedToken,
) -> Result<MintedToken, MintError> {
    let specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(2),
    );
    svc.exchange(
        ExchangeRequest {
            approval: None,
            subject_token: token.compact_jws.clone(),
            caller: ExchangeCaller::Direct(specialist),
            target_backend: name("payments-mcp"),
            target_tool: None,
            requested_scopes: scopes(&["payments:refund"]),
            operation_binding: None,
            canonical_request: None,
        },
        &world.roots,
        &RevocationSet::new(),
        T0.plus(LATER),
    )
}

fn calls_minted(svc: &TokenService, token: &MintedToken) -> u32 {
    svc.txn_record(&token.claims.txn).unwrap().calls_minted
}

#[test]
fn a_root_that_never_left_is_taken_back_with_its_tree_and_its_pod() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let empty = svc.store_size();

    let root = planner_root(&world, &mut svc, 41).unwrap();
    let opened = svc.store_size();
    assert_eq!(
        opened,
        StoreSize {
            trees: 1,
            lineages: 1,
            pod_bindings: 1,
            ..empty
        }
    );

    // Left alone, the tree nobody holds keeps the pod: the planner declares one tree for each
    // pod, so the pod refuses the next root for the life of the process.
    assert_eq!(
        planner_root(&world, &mut svc, 41).unwrap_err(),
        MintError::StateIsolationViolation {
            isolation: StateIsolation::PerTxnPod,
            pod_uid: pod(41),
        }
    );

    assert_eq!(svc.withdraw(&root, T0), Withdrawn::Root);
    assert_eq!(svc.store_size(), empty);
    assert!(svc.txn_record(&root.claims.txn).is_none());

    // The pod opens a tree now, and withdrawing the first again touches nothing of it.
    let again = planner_root(&world, &mut svc, 41).unwrap();
    assert_ne!(again.claims.txn, root.claims.txn);
    assert_eq!(svc.withdraw(&root, T0), Withdrawn::NotHeld);
    assert_eq!(svc.store_size(), opened);
    assert!(svc.txn_record(&again.claims.txn).is_some());
}

#[test]
fn a_withdrawn_root_is_not_a_token_anyone_can_use() {
    // It was never handed out, so this is not a path. It is what stays true if one were: the
    // token is refused as one whose tree has ended is.
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let root = planner_root(&world, &mut svc, 42).unwrap();
    exchange(&world, &mut svc, &root).unwrap();
    let other = planner_root(&world, &mut svc, 43).unwrap();
    assert_eq!(svc.withdraw(&other, T0), Withdrawn::Root);

    assert_eq!(
        exchange(&world, &mut svc, &other).unwrap_err(),
        MintError::TreeExpiredOrExhausted
    );
    assert_eq!(
        renew(&world, &mut svc, &other).unwrap_err(),
        MintError::TreeExpiredOrExhausted
    );
    // The other tree is as it was.
    assert!(svc.txn_record(&root.claims.txn).is_some());
}

#[test]
fn a_pod_bound_to_a_user_stays_bound_because_another_mint_may_rely_on_it() {
    // A specialist serves one user. A second mint for that user finds the pod already bound, is
    // admitted by that, and may hand out its token before the first is withdrawn, so the binding
    // is not the first mint's to undo.
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let doc = catalog_with_self_grant(&world, "specialist-agent", &["a2a:invoke"]);
    svc.update_catalog(world.sign_and_load_catalog(&doc).1)
        .unwrap();
    let rev = RevocationSet::new();
    let root = |svc: &mut TokenService, sub: Subject| {
        support::mint_root(
            svc,
            &world,
            RootMintRequest {
                sub,
                ..service_root(
                    &world,
                    "specialist-agent",
                    &pod(51),
                    cnf_for(b"specialist"),
                    "specialist-agent",
                    &["a2a:invoke"],
                )
            },
            &rev,
            T0,
        )
    };
    let scheduler = Subject::Service(spiffe("finance", "scheduler"));
    let other = Subject::Service(spiffe("finance", "other-scheduler"));

    let first = root(&mut svc, scheduler.clone()).unwrap();
    assert_eq!(svc.store_size().pod_bindings, 1);
    assert_eq!(svc.withdraw(&first, T0), Withdrawn::Root);
    assert_eq!(svc.store_size().trees, 0);
    assert_eq!(svc.store_size().pod_bindings, 1);

    // The same subject may open another tree on the pod, and another subject may not.
    root(&mut svc, scheduler).unwrap();
    assert_eq!(
        root(&mut svc, other).unwrap_err(),
        MintError::StateIsolationViolation {
            isolation: StateIsolation::SingleUser,
            pod_uid: pod(51),
        }
    );
}

#[test]
fn a_renewal_that_never_left_is_taken_back_and_what_it_replaced_may_be_renewed_again() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let root = planner_root(&world, &mut svc, 31).unwrap();
    let before = svc.store_size();
    assert_eq!(calls_minted(&svc, &root), 1);

    let successor = renew(&world, &mut svc, &root).unwrap();
    assert_eq!(calls_minted(&svc, &root), 2);
    assert_eq!(svc.store_size().lineages, before.lineages + 1);
    // Left alone, the root is renewed once and no more, and its successor went nowhere.
    assert_eq!(
        renew(&world, &mut svc, &root).unwrap_err(),
        MintError::TokenAlreadyRenewed
    );

    assert_eq!(svc.withdraw(&successor, T0.plus(LATER)), Withdrawn::Renewal);
    assert_eq!(calls_minted(&svc, &root), 1);
    assert_eq!(svc.store_size(), before);

    // The withdrawn token is not held, and the root renews again into a token that is.
    assert_eq!(
        renew(&world, &mut svc, &successor).unwrap_err(),
        MintError::TreeExpiredOrExhausted
    );
    let second = renew(&world, &mut svc, &root).unwrap();
    assert_ne!(second.claims.jti, successor.claims.jti);
    assert_eq!(calls_minted(&svc, &root), 2);
    // Nor does it make a second withdrawal of the first something to take back, or one that
    // touches the second.
    assert_eq!(svc.withdraw(&successor, T0.plus(LATER)), Withdrawn::NotHeld);
    renew(&world, &mut svc, &second).unwrap();
    assert_eq!(calls_minted(&svc, &root), 3);
}

#[test]
fn an_exchange_is_not_taken_back_because_other_mints_may_stand_on_what_it_charged() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let root = planner_root(&world, &mut svc, 61).unwrap();
    let child = exchange(&world, &mut svc, &root).unwrap();
    let size = svc.store_size();
    assert_eq!(calls_minted(&svc, &root), 2);

    assert_eq!(svc.withdraw(&child, T0.plus(LATER)), Withdrawn::Charged);
    assert_eq!(svc.store_size(), size);
    assert_eq!(calls_minted(&svc, &root), 2);
}

#[test]
fn a_root_with_something_built_on_it_is_not_removed_from_under_it() {
    // The precondition is that the token never left. If it did, and the tree has grown, the
    // tree stays rather than being taken from whoever holds it.
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let root = planner_root(&world, &mut svc, 71).unwrap();
    let child = exchange(&world, &mut svc, &root).unwrap();
    let size = svc.store_size();

    assert_eq!(svc.withdraw(&root, T0.plus(LATER)), Withdrawn::NotHeld);
    assert_eq!(svc.store_size(), size);
    assert!(svc.txn_record(&root.claims.txn).is_some());
    // And the tree still mints: the root is exchanged again, as it would be by its holder.
    assert_eq!(calls_minted(&svc, &child), 2);
    exchange(&world, &mut svc, &root).unwrap();
    assert_eq!(calls_minted(&svc, &child), 3);
    assert_eq!(svc.store_size().trees, 1);
}

#[test]
fn a_mint_whose_tree_has_ended_is_not_held_and_its_pod_stays_bound() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let root = planner_root(&world, &mut svc, 81).unwrap();
    // The tree lasts fifteen minutes unless asked for longer.
    let after = T0.plus(Duration::from_secs(16 * 60));
    assert_eq!(svc.drop_ended_trees(after), 1);
    let dropped = svc.store_size();

    assert_eq!(svc.withdraw(&root, after), Withdrawn::NotHeld);
    // A binding is kept for the life of the process when its tree ends. That is not undone.
    assert_eq!(svc.store_size(), dropped);
    assert_eq!(dropped.pod_bindings, 1);
}

/// The pod bindings are the one part of the service's memory whose loss admits a mint that
/// must be refused, so a host keeps them: the service reports each change, in order, and a
/// service that starts again applies them and refuses what the first one refused.
#[test]
fn the_pod_bindings_a_host_kept_are_enforced_by_the_service_that_restores_them() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    // A host that did not ask is given nothing, and nothing piles up for it.
    planner_root(&world, &mut svc, 40).unwrap();
    assert!(svc.take_pod_binding_changes().is_empty());

    svc.keep_pod_binding_changes();
    let kept = planner_root(&world, &mut svc, 41).unwrap();
    let dropped = planner_root(&world, &mut svc, 42).unwrap();
    assert_eq!(svc.withdraw(&dropped, T0), Withdrawn::Root);
    let held = |n: u32, token: &MintedToken| PodBindingRecord {
        agent: spiffe("finance", "planner-agent"),
        pod: pod(n),
        held_for: PodHeldFor::Tree(token.claims.txn.clone()),
    };
    let changes = svc.take_pod_binding_changes();
    assert_eq!(
        changes,
        [
            PodBindingChange::Bound(held(41, &kept)),
            PodBindingChange::Bound(held(42, &dropped)),
            PodBindingChange::Released(held(42, &dropped)),
        ]
    );
    // Taken once.
    assert!(svc.take_pod_binding_changes().is_empty());

    // The service that starts again knows none of the trees and all of the bindings.
    let mut restarted = world.new_service();
    restarted.keep_pod_binding_changes();
    for change in changes.clone() {
        restarted.restore_pod_binding(change).unwrap();
    }
    assert_eq!(restarted.store_size().pod_bindings, 1);
    assert_eq!(
        planner_root(&world, &mut restarted, 41).unwrap_err(),
        MintError::StateIsolationViolation {
            isolation: StateIsolation::PerTxnPod,
            pod_uid: pod(41),
        }
    );
    planner_root(&world, &mut restarted, 42).unwrap();
    // What was restored is not reported again; the new binding is.
    assert_eq!(restarted.take_pod_binding_changes().len(), 1);

    // A change written twice, as after a crash between the write and its acknowledgement,
    // changes nothing. One that contradicts what is held is refused and changes nothing.
    let mut again = world.new_service();
    for change in changes.iter().chain(&changes).cloned() {
        again.restore_pod_binding(change).unwrap();
    }
    assert_eq!(again.store_size().pod_bindings, 1);
    let other = PodBindingRecord {
        held_for: PodHeldFor::Tree(dropped.claims.txn.clone()),
        ..held(41, &kept)
    };
    for conflicting in [
        PodBindingChange::Bound(other.clone()),
        PodBindingChange::Released(other),
    ] {
        assert_eq!(
            again.restore_pod_binding(conflicting),
            Err(PodBindingConflict)
        );
    }
    assert_eq!(again.store_size().pod_bindings, 1);
}
