//! Adversarial and property-based tests for RFC 6962 Merkle trees (`OBS-073`, `RMP-036`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use proptest::prelude::*;
use tatarus_audit_ledger::{
    INNER_DOMAIN_PREFIX, LEAF_DOMAIN_PREFIX, MerkleError, MerkleTree, compute_root,
    empty_tree_root, hash_inner, hash_leaf, verify_consistency_proof, verify_inclusion_proof,
};
use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;

#[test]
fn rfc6962_domain_separation_defeats_inner_node_leaf_confusion_and_duplicate_leaf_collision() {
    assert_eq!(LEAF_DOMAIN_PREFIX, 0x00);
    assert_eq!(INNER_DOMAIN_PREFIX, 0x01);
    assert_eq!(empty_tree_root(), sha256(b""));

    // 1-leaf tree is SHA-256(0x00 || d0), distinct from unprefixed SHA-256(d0).
    let d0 = b"receipt-0";
    let root1 = compute_root(&[d0.as_slice()]);
    assert_eq!(root1, hash_leaf(d0));
    assert_ne!(root1, sha256(d0));

    // 3-leaf tree splits at k = 2 (largest power of two < 3), NEVER duplicating d2!
    let d1 = b"receipt-1";
    let d2 = b"receipt-2";
    let expected_3 = hash_inner(&hash_inner(&hash_leaf(d0), &hash_leaf(d1)), &hash_leaf(d2));
    assert_eq!(
        compute_root(&[d0.as_slice(), d1.as_slice(), d2.as_slice()]),
        expected_3
    );

    // CVE-2012-2459 defense: 3-leaf tree [d0, d1, d2] MUST differ from 4-leaf tree [d0, d1, d2, d2]!
    let root4_dup = compute_root(&[d0.as_slice(), d1.as_slice(), d2.as_slice(), d2.as_slice()]);
    assert_ne!(expected_3, root4_dup);

    // Second-preimage defense (`OBS-073`): an attacker cannot pass off `hash_leaf(d0) || hash_leaf(d1)`
    // (64 raw bytes) as a leaf against `expected_3`!
    let mut forged_leaf = Vec::with_capacity(64);
    forged_leaf.extend_from_slice(hash_leaf(d0).as_bytes());
    forged_leaf.extend_from_slice(hash_leaf(d1).as_bytes());

    let mut tree = MerkleTree::new();
    tree.push_leaf(d0);
    tree.push_leaf(d1);
    tree.push_leaf(d2);

    // Try forging a 2-leaf inclusion proof where left inner node is claimed to be leaf 0:
    let mut forged_proof = tree.inclusion_proof(2, 3).unwrap();
    forged_proof.leaf_index = 0;
    forged_proof.tree_size = 2;
    assert_eq!(
        verify_inclusion_proof(&forged_proof, &forged_leaf, &expected_3),
        Err(MerkleError::VerificationFailed)
    );

    // Independent recomputation WITHOUT 0x00/0x01 prefixes yields a strictly different root (`OBS-073`).
    let unprefixed_left = {
        let mut b = Vec::new();
        b.extend_from_slice(sha256(d0).as_bytes());
        b.extend_from_slice(sha256(d1).as_bytes());
        sha256(&b)
    };
    let unprefixed_root = {
        let mut b = Vec::new();
        b.extend_from_slice(unprefixed_left.as_bytes());
        b.extend_from_slice(sha256(d2).as_bytes());
        sha256(&b)
    };
    assert_ne!(expected_3, unprefixed_root);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_rfc6962_inclusion_and_consistency_proofs_verify_and_reject_tampering(
        leaf_count in 1usize..=25,
        seed in any::<u8>(),
    ) {
        let mut tree = MerkleTree::new();
        let mut raw_leaves = Vec::with_capacity(leaf_count);
        for i in 0..leaf_count {
            let leaf = format!("leaf-{seed}-{i}").into_bytes();
            tree.push_leaf(&leaf);
            raw_leaves.push(leaf);
        }
        let n = tree.len();
        let full_root = tree.root();
        prop_assert_eq!(full_root, compute_root(&raw_leaves));

        // Every leaf's inclusion proof verifies, and rejects tampered leaf, tampered sibling, or extra trailing hash.
        for (idx, leaf) in raw_leaves.iter().enumerate() {
            let idx_u64 = u64::try_from(idx).unwrap();
            let proof = tree.inclusion_proof(idx_u64, n).unwrap();
            prop_assert!(verify_inclusion_proof(&proof, leaf, &full_root).is_ok());

            let mut bad_leaf = leaf.clone();
            bad_leaf.push(0xff);
            prop_assert!(verify_inclusion_proof(&proof, &bad_leaf, &full_root).is_err());

            if !proof.audit_path.is_empty() {
                let mut tampered = proof.clone();
                let mut bytes = *tampered.audit_path[0].as_bytes();
                bytes[0] ^= 0x01;
                tampered.audit_path[0] = Sha256Digest::from_bytes(bytes);
                prop_assert!(verify_inclusion_proof(&tampered, leaf, &full_root).is_err());
            }

            let mut trailing = proof.clone();
            trailing.audit_path.push(empty_tree_root());
            prop_assert!(verify_inclusion_proof(&trailing, leaf, &full_root).is_err());
        }

        // Every prefix consistency proof (1..=n -> n) verifies and rejects equivocated roots!
        for m in 1..=n {
            let root_m = tree.root_at(m).unwrap();
            let cproof = tree.consistency_proof(m, n).unwrap();
            prop_assert!(verify_consistency_proof(&cproof, &root_m, &full_root).is_ok());

            let mut fake_root_bytes = *full_root.as_bytes();
            fake_root_bytes[0] ^= 0x80;
            let fake_root = Sha256Digest::from_bytes(fake_root_bytes);
            prop_assert!(verify_consistency_proof(&cproof, &root_m, &fake_root).is_err());
        }
    }
}
