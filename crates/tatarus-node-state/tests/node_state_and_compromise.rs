//! Positive and adversarial integration tests for `RMP-039` (per-node signed
//! security state), `RMP-040` (authenticated time + freshness step-down ladder),
//! and `RMP-046` (compromised node-key revocation, active-tree re-signing, and
//! measured duration).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{
    KeyCustody, PodUid, Sha256Digest, SpiffeId, Subject, TrustDomain, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::{
    AccessPolicy, KeyManager, RootKeyClass, SignatureAlgorithm, Signer, SigningKey,
    SoftwareKeyStore, sha256,
};
use tatarus_node_state::{
    AuthenticatedTimeGuard, FreshnessStatement, MAX_AUTH_TIME_SKEW, NodeKeyRevocationList,
    NodeStateError, NodeStateSigner, TimeError, TimeSourceKind, TreeSecurityState,
    execute_compromise_resign_drill, sign_freshness_statement, verify_node_state,
};
use tatarus_revocation::{Freshness, Operation};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, TrustRoot, TrustRoots,
    TrustRootsDocument, WorkingKeyClass, issue_key_certificate, issue_node_certificate,
};
use tempfile::TempDir;

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DOMAIN: &str = "eval.example";

fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{sa}")).unwrap()
}

fn pod(n: u8) -> PodUid {
    PodUid::parse(&format!("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c{n:02}")).unwrap()
}

fn txn(n: u16) -> Txn {
    Txn::parse(&format!("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c{n:04x}")).unwrap()
}

fn subject() -> Subject {
    Subject::User(UserHandle::from_bytes([7; 8]))
}

struct TestPki {
    _dir: TempDir,
    store: SoftwareKeyStore,
    policy: AccessPolicy,
    roots: TrustRoots,
    enrolment_key: SigningKey,
    enrolment_cert: tatarus_crypto::dsse::Envelope,
}

impl TestPki {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let named = |s: &str| spiffe("tatarus-system", s);
        let policy = AccessPolicy {
            issuer: named("issuer"),
            revocation: named("revocation"),
            freshness: named("freshness"),
            enrolment: named("enrolment"),
            ledger_checkpoint: named("ledger"),
            agent_card: named("registry"),
            argument_hash: named("gateway-hash"),
            session_seal: named("gateway-session"),
            approval_code: named("approvals"),
            subject_map: named("subject-map"),
        };
        let store = SoftwareKeyStore::create(&dir.path().join("keys"), policy.clone()).unwrap();
        let day = Duration::from_secs(24 * 60 * 60);
        let trust_roots: Vec<TrustRoot> = [
            RootKeyClass::Issuer,
            RootKeyClass::Revocation,
            RootKeyClass::Freshness,
            RootKeyClass::Enrolment,
        ]
        .into_iter()
        .map(|class| TrustRoot {
            class,
            key: store.root_public_key(class).unwrap(),
            not_before: NOW.minus(day),
            not_after: NOW.plus(day.saturating_mul(100)),
        })
        .collect();
        let doc = TrustRootsDocument::new(
            TrustDomain::parse(DOMAIN).unwrap(),
            1,
            KeyCustody::Evaluation,
            trust_roots,
            Vec::new(),
        );
        let bytes = doc.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();
        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_cert = issue_key_certificate(
            &store,
            RootKeyClass::Enrolment,
            &policy.enrolment,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: named("enrolment"),
                pod_uid: None,
                issued_at: NOW.minus(HOUR),
                not_before: NOW.minus(HOUR),
                not_after: NOW.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        Self {
            _dir: dir,
            store,
            policy,
            roots,
            enrolment_key,
            enrolment_cert,
        }
    }

    fn enroll_node(&self, node_id: &SpiffeId, pod_uid: Option<PodUid>) -> NodeStateSigner {
        let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
        let chain: NodeChain = issue_node_certificate(
            &self.enrolment_key,
            &self.enrolment_cert,
            NodeCertificateRequest {
                key: key.public_key(),
                subject: node_id.clone(),
                pod_uid,
                issued_at: NOW.minus(Duration::from_secs(60)),
                not_before: NOW.minus(Duration::from_secs(60)),
                not_after: NOW.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        let signer: Arc<dyn Signer> = key;
        NodeStateSigner::new(signer, chain, &self.roots, NOW).unwrap()
    }
}

fn tree_state(node_id: &SpiffeId, pod_uid: Option<PodUid>, idx: u16) -> TreeSecurityState {
    TreeSecurityState {
        txn: txn(idx),
        sub: subject(),
        node_id: node_id.clone(),
        pod_uid,
        key_epoch: 1,
        revocation_seq: 42,
        signed_at: NOW,
        expires_at: NOW.plus(Duration::from_secs(300)),
        tainted: false,
        state_digest: Sha256Digest::from_bytes([u8::try_from(idx & 0xFF).unwrap(); 32]),
    }
}

#[test]
fn per_node_signed_state_verifies_under_own_key_and_fails_cross_node_and_tamper_checks() {
    let pki = TestPki::new();
    let revocations = NodeKeyRevocationList::new();
    let node_a_id = spiffe("gateway", "node-a");
    let node_b_id = spiffe("gateway", "node-b");
    let signer_a = pki.enroll_node(&node_a_id, Some(pod(1)));
    let signer_b = pki.enroll_node(&node_b_id, Some(pod(2)));

    // Two nodes hold distinct certified keys (RMP-039).
    assert_ne!(signer_a.key_id(), signer_b.key_id());

    let signed_a = signer_a
        .sign_tree_state(&tree_state(&node_a_id, Some(pod(1)), 1), NOW)
        .unwrap();
    let signed_b = signer_b
        .sign_tree_state(&tree_state(&node_b_id, Some(pod(2)), 2), NOW)
        .unwrap();

    // Each verifies under its own node identity and fails under the other's.
    let v_a =
        verify_node_state(&signed_a, Some(&node_a_id), &pki.roots, &revocations, NOW).unwrap();
    assert_eq!(v_a.key_id, signer_a.key_id());
    assert!(matches!(
        verify_node_state(&signed_a, Some(&node_b_id), &pki.roots, &revocations, NOW),
        Err(NodeStateError::IdentityMismatch)
    ));

    let v_b =
        verify_node_state(&signed_b, Some(&node_b_id), &pki.roots, &revocations, NOW).unwrap();
    assert_eq!(v_b.key_id, signer_b.key_id());
    assert!(matches!(
        verify_node_state(&signed_b, Some(&node_a_id), &pki.roots, &revocations, NOW),
        Err(NodeStateError::IdentityMismatch)
    ));

    // Swapping node A's chain onto node B's signed envelope fails signature check.
    let mut swapped = signed_b.clone();
    swapped.chain = signed_a.chain.clone();
    assert!(matches!(
        verify_node_state(&swapped, None, &pki.roots, &revocations, NOW),
        Err(NodeStateError::Signature)
    ));

    // Node A cannot sign a state claiming Node B's identity.
    assert!(matches!(
        signer_a.sign_tree_state(&tree_state(&node_b_id, Some(pod(2)), 3), NOW),
        Err(NodeStateError::IdentityMismatch)
    ));
}

#[test]
fn authenticated_time_refuses_unauthenticated_and_skewed_sources_and_steps_down_freshness_ladder() {
    let pki = TestPki::new();
    let mut guard = AuthenticatedTimeGuard::new("cluster-a", MAX_AUTH_TIME_SKEW);

    // Before any verified freshness statement, freshness is Unverified (nothing permitted).
    assert_eq!(guard.freshness_at(NOW), Freshness::Unverified);
    assert!(!guard.freshness_at(NOW).permits(Operation::ReadOnly, true));

    // Unauthenticated NTP sample is refused (RMP-040).
    assert_eq!(
        guard
            .accept_time_sample(&TimeSourceKind::UnauthenticatedNtp, NOW, NOW)
            .unwrap_err(),
        TimeError::UnauthenticatedSource
    );

    // Excessive skew (> 500ms) is refused even from an authenticated NTS source (RMP-040, CCA-021).
    let skewed = NOW.plus(Duration::from_secs(5));
    let nts = TimeSourceKind::AuthenticatedNts {
        server_key_id: pki
            .store
            .root_public_key(RootKeyClass::Freshness)
            .unwrap()
            .key_id(),
    };
    assert!(matches!(
        guard.accept_time_sample(&nts, skewed, NOW),
        Err(TimeError::ExcessiveSkew { .. })
    ));

    // Signed freshness statement under RootKeyClass::Freshness succeeds when within skew.
    let stmt = FreshnessStatement {
        cluster: "cluster-a".to_owned(),
        revocation_seq: 10,
        bundle_version: 3,
        authenticated_at: NOW,
        time_source: "rfc8915-nts".to_owned(),
        challenge_nonce: None,
        target_node: None,
    };
    let env = sign_freshness_statement(&pki.store, &pki.policy.freshness, &stmt).unwrap();
    guard
        .accept_freshness_statement(&env, &pki.roots, NOW.plus(Duration::from_millis(200)))
        .unwrap();
    assert_eq!(guard.freshness_at(NOW), Freshness::Fresh);
    assert!(guard.freshness_at(NOW).permits(Operation::HighImpact, true));

    // Withholding freshness statements steps down the ladder, stopping high-impact first (RMP-040):
    // +3s -> Warning (still permits all)
    let at_3s = guard.freshness_at(NOW.plus(Duration::from_secs(3)));
    assert_eq!(at_3s, Freshness::Warning);
    assert!(at_3s.permits(Operation::HighImpact, true));

    // +6s -> Restricted (stops HighImpact, DestructiveWrite, NewDelegation; permits ReadOnly/Additive on live trees)
    let at_6s = guard.freshness_at(NOW.plus(Duration::from_secs(6)));
    assert_eq!(at_6s, Freshness::Restricted);
    assert!(!at_6s.permits(Operation::HighImpact, true));
    assert!(!at_6s.permits(Operation::DestructiveWrite, true));
    assert!(!at_6s.permits(Operation::NewDelegation, true));
    assert!(at_6s.permits(Operation::AdditiveInternalWrite, true));
    assert!(at_6s.permits(Operation::ReadOnly, true));

    // +35s -> SustainedPartition
    let at_35s = guard.freshness_at(NOW.plus(Duration::from_secs(35)));
    assert_eq!(at_35s, Freshness::SustainedPartition);
    assert!(!at_35s.permits(Operation::HighImpact, true));

    // +16m -> Contained (ReadOnly on live trees only; additive writes also stopped)
    let at_16m = guard.freshness_at(NOW.plus(Duration::from_secs(16 * 60)));
    assert_eq!(at_16m, Freshness::Contained);
    assert!(!at_16m.permits(Operation::AdditiveInternalWrite, true));
    assert!(at_16m.permits(Operation::ReadOnly, true));
    assert!(!at_16m.permits(Operation::ReadOnly, false));

    // Clock rollback before last_verified_at fails closed to Unverified.
    assert_eq!(
        guard.freshness_at(NOW.minus(Duration::from_secs(1))),
        Freshness::Unverified
    );
}

#[test]
fn compromised_node_key_revocation_rejects_old_state_resigns_active_trees_and_records_duration() {
    let pki = TestPki::new();
    let mut revocations = NodeKeyRevocationList::new();
    let node_id = spiffe("gateway", "node-compromised");
    let old_signer = pki.enroll_node(&node_id, Some(pod(9)));
    let replacement_signer = pki.enroll_node(&node_id, Some(pod(9)));

    // Sign 25 active delegation trees under the soon-to-be-compromised node key.
    let active_states: Vec<_> = (0_u16..25)
        .map(|i| {
            old_signer
                .sign_tree_state(&tree_state(&node_id, Some(pod(9)), i), NOW)
                .unwrap()
        })
        .collect();

    // Cannot run compromise drill reusing the same key.
    assert!(matches!(
        execute_compromise_resign_drill(
            &active_states,
            &old_signer,
            &pki.roots,
            &mut revocations,
            NOW,
        ),
        Err(NodeStateError::DrillPrecondition(_))
    ));

    // Execute the RMP-046 drill: revoke old key, verify all 25 old states rejected,
    // re-sign all 25 active trees under replacement key at epoch 2, verify all 25 accepted.
    let drill_time = NOW.plus(Duration::from_secs(10));
    let (resigned, report) = execute_compromise_resign_drill(
        &active_states,
        &replacement_signer,
        &pki.roots,
        &mut revocations,
        drill_time,
    )
    .unwrap();

    assert_eq!(report.compromised_node, node_id);
    assert_eq!(report.revoked_key_id, old_signer.key_id());
    assert_eq!(report.replacement_key_id, replacement_signer.key_id());
    assert_eq!(report.trees_resigned, 25);
    assert_eq!(report.verified_old_rejected, 25);
    assert_eq!(report.verified_new_accepted, 25);
    assert_eq!(revocations.revoked_count(), 1);
    assert_eq!(resigned.len(), 25);

    // Every re-signed state carries key_epoch == 2 and verifies cleanly.
    for item in &resigned {
        let verified =
            verify_node_state(item, Some(&node_id), &pki.roots, &revocations, drill_time).unwrap();
        assert_eq!(verified.state.key_epoch, 2);
        assert_eq!(verified.key_id, replacement_signer.key_id());
    }

    // Any new state forged later with the revoked key is also immediately rejected.
    let forged = old_signer
        .sign_tree_state(&tree_state(&node_id, Some(pod(9)), 99), drill_time)
        .unwrap();
    assert!(matches!(
        verify_node_state(
            &forged,
            Some(&node_id),
            &pki.roots,
            &revocations,
            drill_time
        ),
        Err(NodeStateError::KeyRevoked { .. })
    ));
}

#[test]
fn handles_positive_skew_untrusted_nts_keys_enrolment_revocation_and_atomic_drill_errors() {
    let pki = TestPki::new();
    let mut guard = AuthenticatedTimeGuard::new("cluster-sec", MAX_AUTH_TIME_SKEW);

    // 1. `AG-AUD-061`: Positive skew (+500ms) within MAX_AUTH_TIME_SKEW keeps local_now Fresh.
    let stmt = FreshnessStatement {
        cluster: "cluster-sec".to_owned(),
        revocation_seq: 1,
        bundle_version: 1,
        authenticated_at: NOW.plus(Duration::from_millis(500)),
        time_source: "signed-freshness".to_owned(),
        challenge_nonce: None,
        target_node: None,
    };
    let env = sign_freshness_statement(&pki.store, &pki.policy.freshness, &stmt).unwrap();
    guard
        .accept_freshness_statement(&env, &pki.roots, NOW)
        .unwrap();
    assert_eq!(guard.freshness_at(NOW), Freshness::Fresh);

    // 2. `NTG-SWARM-044`: Unregistered NTS key within skew is refused; registered key enforces monotonic rollback.
    let untrusted_nts = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    assert_eq!(
        guard
            .accept_time_sample(
                &TimeSourceKind::AuthenticatedNts {
                    server_key_id: untrusted_nts.public_key().key_id(),
                },
                NOW.plus(Duration::from_millis(500)),
                NOW.plus(Duration::from_millis(600)),
            )
            .unwrap_err(),
        TimeError::UnauthenticatedSource
    );
    guard.register_nts_key(untrusted_nts.public_key().key_id());
    guard
        .accept_time_sample(
            &TimeSourceKind::AuthenticatedNts {
                server_key_id: untrusted_nts.public_key().key_id(),
            },
            NOW.plus(Duration::from_millis(900)),
            NOW.plus(Duration::from_millis(1_000)),
        )
        .unwrap();
    assert_eq!(
        guard
            .accept_time_sample(
                &TimeSourceKind::AuthenticatedNts {
                    server_key_id: untrusted_nts.public_key().key_id(),
                },
                NOW.plus(Duration::from_millis(800)),
                NOW.plus(Duration::from_millis(1_000)),
            )
            .unwrap_err(),
        TimeError::Rollback
    );

    // 3. `NTG-SWARM-014`: signed_at before cert validity window -> KeyNotInForce; revoked enrolment key -> KeyRevoked.
    let node_id = spiffe("gateway", "node-window");
    let signer = pki.enroll_node(&node_id, Some(pod(1)));
    let mut backdated_state = tree_state(&node_id, Some(pod(1)), 1);
    backdated_state.signed_at = NOW.minus(HOUR);
    let backdated_signed = signer.sign_tree_state(&backdated_state, NOW).unwrap();
    let empty_revocations = NodeKeyRevocationList::new();
    assert!(matches!(
        verify_node_state(
            &backdated_signed,
            Some(&node_id),
            &pki.roots,
            &empty_revocations,
            NOW,
        ),
        Err(NodeStateError::KeyNotInForce)
    ));

    let valid_signed = signer
        .sign_tree_state(&tree_state(&node_id, Some(pod(1)), 2), NOW)
        .unwrap();
    let enrol_cert = tatarus_trust::verify_key_certificate(
        &signer.chain().enrolment_certificate,
        &pki.roots,
        WorkingKeyClass::EnrolmentSigning,
        NOW,
    )
    .unwrap();
    let mut enrol_revoked = NodeKeyRevocationList::new();
    enrol_revoked.revoke(enrol_cert.key_id(), *enrol_cert.serial());
    assert!(matches!(
        verify_node_state(
            &valid_signed,
            Some(&node_id),
            &pki.roots,
            &enrol_revoked,
            NOW,
        ),
        Err(NodeStateError::KeyRevoked { .. })
    ));

    // 4. Failed replacement signer in compromise drill leaves `revocations` completely unmutated.
    let wrong_pod_repl = pki.enroll_node(&node_id, Some(pod(2)));
    let mut intact_revocations = NodeKeyRevocationList::new();
    let err = execute_compromise_resign_drill(
        &[valid_signed],
        &wrong_pod_repl,
        &pki.roots,
        &mut intact_revocations,
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, NodeStateError::DrillPrecondition(_)));
    assert_eq!(intact_revocations.revoked_count(), 0);
}

#[test]
fn authoritative_compromise_resign_stateful_verifier_and_bundle_monotonicity_defeat_forgeries() {
    use std::collections::BTreeMap;
    use tatarus_node_state::{
        AuthoritativeTreeRecord, MAX_NODE_STATE_TTL, NodeStateVerifier,
        execute_compromise_resign_from_authority,
    };

    let pki = TestPki::new();
    let node_id = spiffe("gateway", "node-hardened");
    let compromised_signer = pki.enroll_node(&node_id, Some(pod(5)));
    let replacement_signer = pki.enroll_node(&node_id, Some(pod(5)));

    // 1. `TG-AUD-068`: Over-TTL state (> 8h) is refused at signing time.
    let mut ten_hour_state = tree_state(&node_id, Some(pod(5)), 1);
    ten_hour_state.expires_at = NOW.plus(MAX_NODE_STATE_TTL.saturating_add(Duration::from_secs(1)));
    assert!(matches!(
        compromised_signer.sign_tree_state(&ten_hour_state, NOW),
        Err(NodeStateError::TimeWindow)
    ));

    // 2. `TG-AUD-003` (High): Attacker with compromised node key signs `tainted: false`,
    //    spoofed `sub`, and `revocation_seq: 1`, plus a state inside the compromise window.
    let honest_sub = Subject::User(UserHandle::from_bytes([0x11; 8]));
    let spoofed_sub = Subject::User(UserHandle::from_bytes([0x99; 8]));
    let mut forged_clean = tree_state(&node_id, Some(pod(5)), 7);
    forged_clean.sub = spoofed_sub;
    forged_clean.tainted = false;
    forged_clean.revocation_seq = 1;
    forged_clean.signed_at = NOW;
    forged_clean.expires_at = NOW.plus(Duration::from_secs(3_600));
    let signed_forged_clean = compromised_signer
        .sign_tree_state(&forged_clean, NOW)
        .unwrap();

    let mut auth_trees = BTreeMap::new();
    auth_trees.insert(
        txn(7),
        AuthoritativeTreeRecord {
            txn: txn(7),
            sub: honest_sub.clone(),
            min_revocation_seq: 88,
            max_expires_at: NOW.plus(Duration::from_secs(600)),
            tainted: false,
            state_digest: None,
        },
    );

    // State signed inside `suspected_compromise_since` (`NOW`) is refused without revoking prematurely.
    let mut rev_window = NodeKeyRevocationList::new();
    let drill_now = NOW.plus(Duration::from_secs(30));
    assert!(matches!(
        execute_compromise_resign_from_authority(
            std::slice::from_ref(&signed_forged_clean),
            &auth_trees,
            Some(NOW),
            &replacement_signer,
            &pki.roots,
            &mut rev_window,
            drill_now,
        ),
        Err(NodeStateError::CompromiseWindow)
    ));
    assert_eq!(rev_window.revoked_count(), 0);

    // Pre-window state is rebuilt strictly from `auth_trees` (restoring `honest_sub`,
    // `revocation_seq: 88`, clamped `max_expires_at`, recomputed `state_digest`, and forced `tainted: true`).
    let mut revocations = NodeKeyRevocationList::new();
    let (resigned, _report) = execute_compromise_resign_from_authority(
        std::slice::from_ref(&signed_forged_clean),
        &auth_trees,
        Some(NOW.plus(Duration::from_secs(5))),
        &replacement_signer,
        &pki.roots,
        &mut revocations,
        drill_now,
    )
    .unwrap();
    let mut verifier = NodeStateVerifier::new();
    let verified_rebuilt = verifier
        .verify_and_advance(
            &resigned[0],
            Some(&node_id),
            None,
            &pki.roots,
            &revocations,
            drill_now,
        )
        .unwrap();
    assert_eq!(verified_rebuilt.state.sub, honest_sub);
    assert_eq!(verified_rebuilt.state.revocation_seq, 88);
    assert_eq!(
        verified_rebuilt.state.expires_at,
        NOW.plus(Duration::from_secs(600))
    );
    assert!(
        verified_rebuilt.state.tainted,
        "compromise re-sign must force tainted = true"
    );

    // 3. `TG-AUD-068`: `NodeStateVerifier` refuses `tainted: false` regression, epoch rollback, and bad `state_digest`.
    let untainted_regression = TreeSecurityState {
        txn: txn(7),
        sub: honest_sub.clone(),
        node_id: node_id.clone(),
        pod_uid: Some(pod(5)),
        key_epoch: 3,
        revocation_seq: 90,
        signed_at: drill_now.plus(Duration::from_secs(1)),
        expires_at: NOW.plus(Duration::from_secs(600)),
        tainted: false,
        state_digest: Sha256Digest::from_bytes([0u8; 32]),
    }
    .with_computed_digest()
    .unwrap();
    let signed_regression = replacement_signer
        .sign_tree_state(
            &untainted_regression,
            drill_now.plus(Duration::from_secs(1)),
        )
        .unwrap();
    assert!(matches!(
        verifier.verify_and_advance(
            &signed_regression,
            Some(&node_id),
            None,
            &pki.roots,
            &revocations,
            drill_now.plus(Duration::from_secs(1)),
        ),
        Err(NodeStateError::StateRollback)
    ));

    let bad_digest_state = TreeSecurityState {
        txn: txn(8),
        sub: honest_sub,
        node_id: node_id.clone(),
        pod_uid: Some(pod(5)),
        key_epoch: 1,
        revocation_seq: 90,
        signed_at: drill_now,
        expires_at: drill_now.plus(Duration::from_secs(300)),
        tainted: true,
        state_digest: Sha256Digest::from_bytes([0xAA; 32]),
    };
    let signed_bad_digest = replacement_signer
        .sign_tree_state(&bad_digest_state, drill_now)
        .unwrap();
    assert!(matches!(
        verifier.verify_and_advance(
            &signed_bad_digest,
            Some(&node_id),
            None,
            &pki.roots,
            &revocations,
            drill_now,
        ),
        Err(NodeStateError::DigestMismatch)
    ));

    // 4. `TG-AUD-074`: `AuthenticatedTimeGuard` refuses `bundle_version` rollback.
    let mut guard = AuthenticatedTimeGuard::new("cluster-b", MAX_AUTH_TIME_SKEW);
    let stmt_v5 = FreshnessStatement {
        cluster: "cluster-b".to_owned(),
        revocation_seq: 10,
        bundle_version: 5,
        authenticated_at: NOW,
        time_source: "signed-freshness".to_owned(),
        challenge_nonce: None,
        target_node: None,
    };
    let env_v5 = sign_freshness_statement(&pki.store, &pki.policy.freshness, &stmt_v5).unwrap();
    guard
        .accept_freshness_statement(&env_v5, &pki.roots, NOW)
        .unwrap();
    assert_eq!(guard.last_bundle_version(), 5);

    let stmt_v4 = FreshnessStatement {
        cluster: "cluster-b".to_owned(),
        revocation_seq: 11,
        bundle_version: 4,
        authenticated_at: NOW.plus(Duration::from_secs(1)),
        time_source: "signed-freshness".to_owned(),
        challenge_nonce: None,
        target_node: None,
    };
    let env_v4 = sign_freshness_statement(&pki.store, &pki.policy.freshness, &stmt_v4).unwrap();
    assert_eq!(
        guard
            .accept_freshness_statement(&env_v4, &pki.roots, NOW.plus(Duration::from_secs(1)))
            .unwrap_err(),
        TimeError::Rollback
    );
    assert_eq!(guard.last_bundle_version(), 5);
    assert_eq!(guard.last_revocation_seq(), 10);

    // 5. `NTG-SWARM-044`: Public `accept_time_sample` refuses unverified `SignedFreshnessStatement`,
    //    and `SignedNtsSample` enforces Ed25519 signature, cluster scope, skew, and monotonicity.
    assert_eq!(
        guard
            .accept_time_sample(
                &TimeSourceKind::SignedFreshnessStatement,
                NOW.plus(Duration::from_secs(1)),
                NOW.plus(Duration::from_secs(1)),
            )
            .unwrap_err(),
        TimeError::UnauthenticatedSource
    );
    let nts_signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let sample_t1 = NOW.plus(Duration::from_secs(2));
    let signed_nts =
        tatarus_node_state::SignedNtsSample::sign(&nts_signer, "cluster-b", sample_t1).unwrap();
    // Unregistered NTS public key fails closed.
    assert_eq!(
        guard
            .accept_verified_nts_sample(&signed_nts, sample_t1)
            .unwrap_err(),
        TimeError::UnauthenticatedSource
    );
    guard.register_nts_public_key(nts_signer.public_key());
    assert_eq!(
        guard
            .accept_verified_nts_sample(&signed_nts, sample_t1)
            .unwrap(),
        sample_t1
    );
    // Tampered signature fails closed.
    let mut tampered = signed_nts.clone();
    tampered.signature[0] ^= 0xFF;
    assert_eq!(
        guard
            .accept_verified_nts_sample(&tampered, sample_t1)
            .unwrap_err(),
        TimeError::Signature
    );
    // Wrong cluster scope fails closed.
    let wrong_cluster =
        tatarus_node_state::SignedNtsSample::sign(&nts_signer, "cluster-other", sample_t1).unwrap();
    assert_eq!(
        guard
            .accept_verified_nts_sample(&wrong_cluster, sample_t1)
            .unwrap_err(),
        TimeError::InvalidScope
    );

    // 6. `TG-AUD-003`: Forged `key_epoch == (1 << 53) - 1` (JCS MAX_SAFE_INTEGER) fails closed
    //    BEFORE revoking the key (preventing post-revoke canonicalization DoS), and
    //    `execute_compromise_resign_from_authority_with_epoch` enforces explicit epoch floor.
    let compromised_node = spiffe("gateway", "node-epoch-max");
    let bad_signer = pki.enroll_node(&compromised_node, Some(pod(9)));
    let fresh_signer = pki.enroll_node(&compromised_node, Some(pod(9)));
    let max_epoch_state = TreeSecurityState {
        txn: txn(99),
        sub: subject(),
        node_id: compromised_node.clone(),
        pod_uid: Some(pod(9)),
        key_epoch: (1_u64 << 53) - 1,
        revocation_seq: 1,
        signed_at: NOW,
        expires_at: NOW.plus(Duration::from_secs(600)),
        tainted: false,
        state_digest: Sha256Digest::from_bytes([0u8; 32]),
    }
    .with_computed_digest()
    .unwrap();
    let signed_max_epoch = bad_signer.sign_tree_state(&max_epoch_state, NOW).unwrap();
    let mut auth_max = std::collections::BTreeMap::new();
    auth_max.insert(
        txn(99),
        AuthoritativeTreeRecord {
            txn: txn(99),
            sub: subject(),
            min_revocation_seq: 5,
            max_expires_at: NOW.plus(Duration::from_secs(600)),
            tainted: true,
            state_digest: None,
        },
    );
    let mut rev_max = NodeKeyRevocationList::new();
    assert!(matches!(
        execute_compromise_resign_from_authority(
            std::slice::from_ref(&signed_max_epoch),
            &auth_max,
            None,
            &fresh_signer,
            &pki.roots,
            &mut rev_max,
            drill_now,
        ),
        Err(NodeStateError::DrillPrecondition(_))
    ));
    assert_eq!(rev_max.revoked_count(), 0);

    let normal_state = TreeSecurityState {
        key_epoch: 5,
        ..max_epoch_state
    }
    .with_computed_digest()
    .unwrap();
    let signed_normal = bad_signer.sign_tree_state(&normal_state, NOW).unwrap();
    assert!(matches!(
        tatarus_node_state::execute_compromise_resign_from_authority_with_epoch(
            std::slice::from_ref(&signed_normal),
            &auth_max,
            None,
            5, // not strictly greater than prior key_epoch 5
            &fresh_signer,
            &pki.roots,
            &mut rev_max,
            drill_now,
        ),
        Err(NodeStateError::DrillPrecondition(_))
    ));
    let (resigned_explicit, _) =
        tatarus_node_state::execute_compromise_resign_from_authority_with_epoch(
            std::slice::from_ref(&signed_normal),
            &auth_max,
            None,
            42,
            &fresh_signer,
            &pki.roots,
            &mut rev_max,
            drill_now,
        )
        .unwrap();
    let verified_explicit = verify_node_state(
        &resigned_explicit[0],
        Some(&compromised_node),
        &pki.roots,
        &rev_max,
        drill_now,
    )
    .unwrap();
    assert_eq!(verified_explicit.state.key_epoch, 42);
}

#[test]
fn default_skew_is_500ms_and_rejects_501ms_cca_021() {
    let pki = TestPki::new();
    assert_eq!(MAX_AUTH_TIME_SKEW, Duration::from_millis(500));

    let mut guard = AuthenticatedTimeGuard::new("cluster-skew", MAX_AUTH_TIME_SKEW);
    let nts_signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    guard.register_nts_key(nts_signer.public_key().key_id());
    let nts = TimeSourceKind::AuthenticatedNts {
        server_key_id: nts_signer.public_key().key_id(),
    };

    // Exactly 500ms skew is permitted.
    guard
        .accept_time_sample(&nts, NOW.plus(Duration::from_millis(500)), NOW)
        .unwrap();

    // 501ms skew is refused with ExcessiveSkew.
    assert_eq!(
        guard
            .accept_time_sample(&nts, NOW.plus(Duration::from_millis(501)), NOW)
            .unwrap_err(),
        TimeError::ExcessiveSkew {
            skew_ms: 501,
            max_ms: 500,
        }
    );

    // Same 501ms boundary holds for signed freshness statements.
    let stmt = FreshnessStatement {
        cluster: "cluster-skew".to_owned(),
        revocation_seq: 1,
        bundle_version: 1,
        authenticated_at: NOW.plus(Duration::from_millis(501)),
        time_source: "signed-freshness".to_owned(),
        challenge_nonce: None,
        target_node: None,
    };
    let env = sign_freshness_statement(&pki.store, &pki.policy.freshness, &stmt).unwrap();
    assert_eq!(
        guard
            .accept_freshness_statement(&env, &pki.roots, NOW)
            .unwrap_err(),
        TimeError::ExcessiveSkew {
            skew_ms: 501,
            max_ms: 500,
        }
    );
}

#[test]
fn freshness_challenge_and_persisted_watermark_defeat_restart_clock_rollback_replay_cc_swarm_019() {
    let pki = TestPki::new();
    let node_a = spiffe("gateway", "node-a");
    let node_b = spiffe("gateway", "node-b");
    let mono0 = std::time::Instant::now();

    let mut guard =
        AuthenticatedTimeGuard::new_for_node("cluster-replay", MAX_AUTH_TIME_SKEW, node_a.clone());
    let nonce1 = guard.issue_freshness_challenge_at(mono0).unwrap();
    assert_eq!(nonce1.len(), 64);

    // Statement missing challenge nonce or targeting another node is refused.
    let unchallenged = FreshnessStatement {
        cluster: "cluster-replay".to_owned(),
        revocation_seq: 10,
        bundle_version: 2,
        authenticated_at: NOW,
        time_source: "signed-freshness".to_owned(),
        challenge_nonce: None,
        target_node: Some(node_a.clone()),
    };
    let env_unchallenged =
        sign_freshness_statement(&pki.store, &pki.policy.freshness, &unchallenged).unwrap();
    assert_eq!(
        guard
            .accept_freshness_statement_at(&env_unchallenged, &pki.roots, NOW, None, mono0)
            .unwrap_err(),
        TimeError::ChallengeRequired
    );

    let wrong_node = FreshnessStatement {
        challenge_nonce: Some(nonce1.clone()),
        target_node: Some(node_b),
        ..unchallenged.clone()
    };
    let env_wrong_node =
        sign_freshness_statement(&pki.store, &pki.policy.freshness, &wrong_node).unwrap();
    assert_eq!(
        guard
            .accept_freshness_statement_at(&env_wrong_node, &pki.roots, NOW, None, mono0)
            .unwrap_err(),
        TimeError::ChallengeRequired
    );

    // Properly challenged statement succeeds and consumes the single-use nonce.
    let valid_stmt = FreshnessStatement {
        challenge_nonce: Some(nonce1),
        target_node: Some(node_a.clone()),
        ..unchallenged
    };
    let captured_env =
        sign_freshness_statement(&pki.store, &pki.policy.freshness, &valid_stmt).unwrap();
    guard
        .accept_freshness_statement_at(&captured_env, &pki.roots, NOW, Some(10), mono0)
        .unwrap();
    assert_eq!(
        guard.freshness_at_with_monotonic(NOW, mono0),
        Freshness::Fresh
    );

    // Replaying the same captured statement on the same guard fails (single-use nonce consumed).
    assert_eq!(
        guard
            .accept_freshness_statement_at(&captured_env, &pki.roots, NOW, Some(10), mono0)
            .unwrap_err(),
        TimeError::ChallengeRequired
    );

    // Simulated restart with disk wiped + host clock rolled back to NOW: fresh node-bound guard
    // has a different random challenge nonce, defeating replay without trusting disk.
    let mut restarted_clean =
        AuthenticatedTimeGuard::new_for_node("cluster-replay", MAX_AUTH_TIME_SKEW, node_a.clone());
    let _nonce2 = restarted_clean.issue_freshness_challenge_at(mono0).unwrap();
    assert_eq!(
        restarted_clean
            .accept_freshness_statement_at(&captured_env, &pki.roots, NOW, Some(10), mono0)
            .unwrap_err(),
        TimeError::ChallengeRequired
    );
    assert_eq!(
        restarted_clean.freshness_at_with_monotonic(NOW, mono0),
        Freshness::Unverified
    );

    // Expired challenge nonce is refused.
    let mut exp_guard =
        AuthenticatedTimeGuard::new_for_node("cluster-replay", MAX_AUTH_TIME_SKEW, node_a.clone())
            .with_max_challenge_age(Duration::from_secs(5));
    let nonce_exp = exp_guard.issue_freshness_challenge_at(mono0).unwrap();
    let stmt_exp = FreshnessStatement {
        challenge_nonce: Some(nonce_exp),
        target_node: Some(node_a.clone()),
        ..valid_stmt.clone()
    };
    let env_exp = sign_freshness_statement(&pki.store, &pki.policy.freshness, &stmt_exp).unwrap();
    assert_eq!(
        exp_guard
            .accept_freshness_statement_at(
                &env_exp,
                &pki.roots,
                NOW,
                Some(10),
                mono0 + Duration::from_secs(6),
            )
            .unwrap_err(),
        TimeError::ChallengeExpired
    );

    // Persisted watermark defence-in-depth keeps restarted guard Unverified until refreshed
    // and rejects older revocation_seq even without challenge binding.
    let wm = guard.export_watermark();
    let mut restored = AuthenticatedTimeGuard::new("cluster-replay", MAX_AUTH_TIME_SKEW)
        .with_persisted_watermark(&wm)
        .unwrap();
    assert_eq!(restored.freshness_at(NOW), Freshness::Unverified);
    let older_stmt = FreshnessStatement {
        cluster: "cluster-replay".to_owned(),
        revocation_seq: 9,
        bundle_version: 2,
        authenticated_at: NOW,
        time_source: "signed-freshness".to_owned(),
        challenge_nonce: None,
        target_node: None,
    };
    let env_older =
        sign_freshness_statement(&pki.store, &pki.policy.freshness, &older_stmt).unwrap();
    assert_eq!(
        restored
            .accept_freshness_statement(&env_older, &pki.roots, NOW)
            .unwrap_err(),
        TimeError::Rollback
    );
}

#[test]
fn pinned_wall_clock_skew_rejection_and_lagging_journal_degrade_freshness_cca_020() {
    let pki = TestPki::new();
    let mono0 = std::time::Instant::now();
    let mut guard = AuthenticatedTimeGuard::new("cluster-mono", MAX_AUTH_TIME_SKEW);

    let stmt_t0 = FreshnessStatement {
        cluster: "cluster-mono".to_owned(),
        revocation_seq: 20,
        bundle_version: 1,
        authenticated_at: NOW,
        time_source: "signed-freshness".to_owned(),
        challenge_nonce: None,
        target_node: None,
    };
    let env_t0 = sign_freshness_statement(&pki.store, &pki.policy.freshness, &stmt_t0).unwrap();
    guard
        .accept_freshness_statement_at(&env_t0, &pki.roots, NOW, Some(20), mono0)
        .unwrap();
    assert_eq!(
        guard.freshness_at_with_monotonic(NOW, mono0),
        Freshness::Fresh
    );

    // 1. Host wall clock pinned at NOW + 1s while monotonic Instant advances: ladder still degrades.
    let frozen_wall = NOW.plus(Duration::from_secs(1));
    assert_eq!(
        guard.freshness_at_with_monotonic(frozen_wall, mono0 + Duration::from_secs(6)),
        Freshness::Restricted
    );
    assert_eq!(
        guard.freshness_at_with_monotonic(frozen_wall, mono0 + Duration::from_secs(16 * 60)),
        Freshness::Contained
    );

    // 2. Unregistered NTS key skew does NOT DoS/degrade a healthy guard.
    let rogue_nts = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    assert!(matches!(
        guard.accept_time_sample(
            &TimeSourceKind::AuthenticatedNts {
                server_key_id: rogue_nts.public_key().key_id(),
            },
            NOW.plus(Duration::from_secs(10)),
            frozen_wall,
        ),
        Err(TimeError::ExcessiveSkew { .. })
    ));
    assert!(!guard.is_clock_degraded());
    assert_eq!(
        guard.freshness_at_with_monotonic(frozen_wall, mono0 + Duration::from_secs(1)),
        Freshness::Fresh
    );

    // 3. Authenticated freshness statement proving wall clock is pinned (ExcessiveSkew)
    //    immediately degrades freshness_at(frozen_wall) to Unverified.
    let real_t1 = FreshnessStatement {
        cluster: "cluster-mono".to_owned(),
        revocation_seq: 21,
        bundle_version: 1,
        authenticated_at: NOW.plus(Duration::from_secs(10)),
        time_source: "signed-freshness".to_owned(),
        challenge_nonce: None,
        target_node: None,
    };
    let env_t1 = sign_freshness_statement(&pki.store, &pki.policy.freshness, &real_t1).unwrap();
    assert!(matches!(
        guard.accept_freshness_statement_at(
            &env_t1,
            &pki.roots,
            frozen_wall,
            Some(21),
            mono0 + Duration::from_secs(1),
        ),
        Err(TimeError::ExcessiveSkew { .. })
    ));
    assert!(guard.is_clock_degraded());
    assert_eq!(
        guard.freshness_at_with_monotonic(frozen_wall, mono0 + Duration::from_secs(1)),
        Freshness::Unverified
    );

    // 4. Recovering with an honest clock clears degradation; lagging journal head degrades again.
    let honest_now = NOW.plus(Duration::from_secs(10));
    guard
        .accept_freshness_statement_at(
            &env_t1,
            &pki.roots,
            honest_now,
            Some(21),
            mono0 + Duration::from_secs(10),
        )
        .unwrap();
    assert!(!guard.is_clock_degraded());
    assert_eq!(
        guard.freshness_at_with_monotonic(honest_now, mono0 + Duration::from_secs(10)),
        Freshness::Fresh
    );

    let stmt_t2 = FreshnessStatement {
        cluster: "cluster-mono".to_owned(),
        revocation_seq: 25,
        bundle_version: 1,
        authenticated_at: honest_now.plus(Duration::from_secs(1)),
        time_source: "signed-freshness".to_owned(),
        challenge_nonce: None,
        target_node: None,
    };
    let env_t2 = sign_freshness_statement(&pki.store, &pki.policy.freshness, &stmt_t2).unwrap();
    assert_eq!(
        guard
            .accept_freshness_statement_with_journal_head(
                &env_t2,
                &pki.roots,
                honest_now.plus(Duration::from_secs(1)),
                21, // local applied journal lags behind 25
            )
            .unwrap_err(),
        TimeError::JournalBehind {
            required_seq: 25,
            applied_seq: 21,
        }
    );
    assert!(guard.is_clock_degraded());
    assert_eq!(
        guard.freshness_at(honest_now.plus(Duration::from_secs(1))),
        Freshness::Unverified
    );
}

#[test]
fn node_state_verifier_isolates_watermarks_and_quotas_per_node_cca_008() {
    use tatarus_node_state::{MAX_WATERMARKS_PER_NODE, NodeStateVerifier};

    let pki = TestPki::new();
    let revocations = NodeKeyRevocationList::new();
    let node_a = spiffe("gateway", "node-a");
    let node_b = spiffe("gateway", "node-b");
    let signer_a = pki.enroll_node(&node_a, Some(pod(1)));
    let signer_b = pki.enroll_node(&node_b, Some(pod(2)));
    let honest_sub = subject();
    let spoofed_sub = Subject::User(UserHandle::from_bytes([0x42; 8]));

    let mut verifier = NodeStateVerifier::with_limits(64, 4);

    // Node A signs a high-epoch state for Txn 1; Node B's lower-epoch genuine state for the
    // same Txn 1 must STILL verify because key_epoch is per-node.
    let mut state_a_t1 = tree_state(&node_a, Some(pod(1)), 1);
    state_a_t1.key_epoch = 999;
    state_a_t1 = state_a_t1.with_computed_digest().unwrap();
    let signed_a_t1 = signer_a.sign_tree_state(&state_a_t1, NOW).unwrap();
    verifier
        .verify_and_advance_with_subject(
            &signed_a_t1,
            Some(&node_a),
            Some(&honest_sub),
            None,
            &pki.roots,
            &revocations,
            NOW,
        )
        .unwrap();

    let state_b_t1 = tree_state(&node_b, Some(pod(2)), 1)
        .with_computed_digest()
        .unwrap();
    let signed_b_t1 = signer_b.sign_tree_state(&state_b_t1, NOW).unwrap();
    verifier
        .verify_and_advance_with_subject(
            &signed_b_t1,
            Some(&node_b),
            Some(&honest_sub),
            None,
            &pki.roots,
            &revocations,
            NOW,
        )
        .unwrap();

    // Authoritative subject mismatch is refused with IdentityMismatch.
    let mut bad_sub_state = tree_state(&node_a, Some(pod(1)), 2);
    bad_sub_state.sub = spoofed_sub;
    bad_sub_state = bad_sub_state.with_computed_digest().unwrap();
    let signed_bad_sub = signer_a.sign_tree_state(&bad_sub_state, NOW).unwrap();
    assert!(matches!(
        verifier.verify_and_advance_with_subject(
            &signed_bad_sub,
            Some(&node_a),
            Some(&honest_sub),
            None,
            &pki.roots,
            &revocations,
            NOW,
        ),
        Err(NodeStateError::IdentityMismatch)
    ));

    // Fill Node A's per-node quota (4 entries: Txns 1, 10, 11, 12). The 5th distinct Txn
    // from Node A fails with CapacityExceeded, while Node B's new Txn still verifies!
    for idx in [10_u16, 11, 12] {
        let st = tree_state(&node_a, Some(pod(1)), idx)
            .with_computed_digest()
            .unwrap();
        let signed = signer_a.sign_tree_state(&st, NOW).unwrap();
        verifier
            .verify_and_advance(&signed, Some(&node_a), None, &pki.roots, &revocations, NOW)
            .unwrap();
    }
    let overflow_a = tree_state(&node_a, Some(pod(1)), 13)
        .with_computed_digest()
        .unwrap();
    let signed_overflow_a = signer_a.sign_tree_state(&overflow_a, NOW).unwrap();
    assert!(matches!(
        verifier.verify_and_advance(
            &signed_overflow_a,
            Some(&node_a),
            None,
            &pki.roots,
            &revocations,
            NOW,
        ),
        Err(NodeStateError::CapacityExceeded)
    ));

    let fresh_b = tree_state(&node_b, Some(pod(2)), 20)
        .with_computed_digest()
        .unwrap();
    let signed_fresh_b = signer_b.sign_tree_state(&fresh_b, NOW).unwrap();
    verifier
        .verify_and_advance(
            &signed_fresh_b,
            Some(&node_b),
            None,
            &pki.roots,
            &revocations,
            NOW,
        )
        .unwrap();

    // Default per-node quota is strictly smaller than global capacity so one node cannot
    // exhaust the default 65,536-entry global table.
    const { assert!(MAX_WATERMARKS_PER_NODE < tatarus_node_state::MAX_TRACKED_TREE_WATERMARKS) };
}

#[test]
fn cluster_authority_compromise_resign_defeats_backdating_and_inflated_epoch_cca_055() {
    use std::collections::BTreeMap;
    use tatarus_node_state::{
        AuthoritativeCompromiseContext, AuthoritativeTreeRecord,
        execute_compromise_resign_from_cluster_authority,
    };

    let pki = TestPki::new();
    let node_id = spiffe("gateway", "node-cca055");
    let compromised = pki.enroll_node(&node_id, Some(pod(3)));
    let replacement = pki.enroll_node(&node_id, Some(pod(3)));
    let compromise_start = NOW.plus(Duration::from_secs(10));
    let recovery_now = NOW.plus(Duration::from_secs(30));

    // Attacker holds compromised key after compromise_start, backdates signed_at to NOW,
    // and inflates key_epoch to JCS MAX_SAFE_INTEGER ((1 << 53) - 1).
    let attacker_state = TreeSecurityState {
        txn: txn(55),
        sub: Subject::User(UserHandle::from_bytes([0xEE; 8])),
        node_id: node_id.clone(),
        pod_uid: Some(pod(3)),
        key_epoch: (1_u64 << 53) - 1,
        revocation_seq: 1,
        signed_at: NOW, // backdated prior to compromise_start
        expires_at: NOW.plus(Duration::from_secs(3_600)),
        tainted: false,
        state_digest: Sha256Digest::from_bytes([0u8; 32]),
    }
    .with_computed_digest()
    .unwrap();
    let signed_attacker = compromised.sign_tree_state(&attacker_state, NOW).unwrap();

    let honest_sub = subject();
    let mut trees = BTreeMap::new();
    trees.insert(
        txn(55),
        AuthoritativeTreeRecord {
            txn: txn(55),
            sub: honest_sub.clone(),
            min_revocation_seq: 120,
            max_expires_at: NOW.plus(Duration::from_secs(600)),
            tainted: false,
            state_digest: None,
        },
    );

    // 1. Ledger observed the state INSIDE the compromise window -> refused even though signed_at was backdated!
    let mut observed_late = BTreeMap::new();
    observed_late.insert(txn(55), compromise_start);
    let ctx_late = AuthoritativeCompromiseContext {
        trees: trees.clone(),
        ledger_observed_at: observed_late,
        authoritative_prior_epoch: 5,
        suspected_compromise_since: compromise_start,
    };
    let mut rev_late = NodeKeyRevocationList::new();
    assert!(matches!(
        execute_compromise_resign_from_cluster_authority(
            std::slice::from_ref(&signed_attacker),
            &ctx_late,
            &replacement,
            &pki.roots,
            &mut rev_late,
            recovery_now,
        ),
        Err(NodeStateError::CompromiseWindow)
    ));
    assert_eq!(rev_late.revoked_count(), 0);

    // 2. Missing ledger observation -> fail-closed CompromiseWindow.
    let ctx_missing = AuthoritativeCompromiseContext {
        trees: trees.clone(),
        ledger_observed_at: BTreeMap::new(),
        authoritative_prior_epoch: 5,
        suspected_compromise_since: compromise_start,
    };
    assert!(matches!(
        execute_compromise_resign_from_cluster_authority(
            std::slice::from_ref(&signed_attacker),
            &ctx_missing,
            &replacement,
            &pki.roots,
            &mut rev_late,
            recovery_now,
        ),
        Err(NodeStateError::CompromiseWindow)
    ));
    assert_eq!(rev_late.revoked_count(), 0);

    // 3. When ledger genuinely observed the state BEFORE compromise_start, attacker-inflated
    //    key_epoch ((1 << 53) - 1) is ignored and replaced with authoritative_prior_epoch + 1 (6),
    //    while rebuilding sub, revocation_seq, expires_at, and forcing tainted = true.
    let mut observed_early = BTreeMap::new();
    observed_early.insert(txn(55), NOW.plus(Duration::from_secs(2)));
    let ctx_early = AuthoritativeCompromiseContext {
        trees,
        ledger_observed_at: observed_early,
        authoritative_prior_epoch: 5,
        suspected_compromise_since: compromise_start,
    };
    let mut rev_ok = NodeKeyRevocationList::new();
    let (resigned, report) = execute_compromise_resign_from_cluster_authority(
        std::slice::from_ref(&signed_attacker),
        &ctx_early,
        &replacement,
        &pki.roots,
        &mut rev_ok,
        recovery_now,
    )
    .unwrap();
    assert_eq!(report.trees_resigned, 1);
    let verified = verify_node_state(
        &resigned[0],
        Some(&node_id),
        &pki.roots,
        &rev_ok,
        recovery_now,
    )
    .unwrap();
    assert_eq!(verified.state.key_epoch, 6);
    assert_eq!(verified.state.sub, honest_sub);
    assert_eq!(verified.state.revocation_seq, 120);
    assert!(verified.state.tainted);
}
