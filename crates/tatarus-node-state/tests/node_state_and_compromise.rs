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

    // Excessive skew (> 2s) is refused even from an authenticated NTS source (RMP-040).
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
    enrol_revoked
        .revoke(enrol_cert.key_id(), *enrol_cert.serial())
        .unwrap();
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
            authoritative_key_epoch: 1,
            ledger_observed_at: Some(NOW),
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
}

#[test]
fn revocation_list_persists_atomically_across_restart_and_refuses_symlinks_or_tampering() {
    use tatarus_node_state::NodeStateVerifier;

    let pki = TestPki::new();
    let node_id = spiffe("gateway", "node-restart");
    let compromised_signer = pki.enroll_node(&node_id, Some(pod(9)));
    let state = tree_state(&node_id, Some(pod(9)), 11);
    let signed_before_compromise = compromised_signer.sign_tree_state(&state, NOW).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let rev_path = dir.path().join("node-revocations.json");

    let mut revocations = NodeKeyRevocationList::new();
    revocations
        .revoke(compromised_signer.key_id(), *compromised_signer.serial())
        .unwrap();
    revocations.save_to_path(&rev_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&rev_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "persisted revocation list must be mode 0o600");
    }

    // Simulate process restart: reload from disk into a fresh verifier and confirm the
    // compromised node key remains revoked.
    let reloaded = NodeKeyRevocationList::load_from_path(&rev_path).unwrap();
    assert_eq!(reloaded, revocations);
    let mut fresh_verifier = NodeStateVerifier::new();
    assert!(matches!(
        fresh_verifier.verify_and_advance(
            &signed_before_compromise,
            Some(&node_id),
            None,
            &pki.roots,
            &reloaded,
            NOW,
        ),
        Err(NodeStateError::KeyRevoked { .. })
    ));

    // Symlink targets must be refused on both save and load.
    #[cfg(unix)]
    {
        let link_path = dir.path().join("symlink-revocations.json");
        std::os::unix::fs::symlink(&rev_path, &link_path).unwrap();
        assert!(matches!(
            revocations.save_to_path(&link_path),
            Err(NodeStateError::Persistence(_))
        ));
        assert!(matches!(
            NodeKeyRevocationList::load_from_path(&link_path),
            Err(NodeStateError::Persistence(_))
        ));
    }

    // Non-canonical JSON (extra whitespace or unknown fields) must fail closed.
    let non_canonical = dir.path().join("non-canonical.json");
    std::fs::write(
        &non_canonical,
        b"{ \"revoked_keys\": [], \"revoked_serials\": [] }\n",
    )
    .unwrap();
    assert!(matches!(
        NodeKeyRevocationList::load_from_path(&non_canonical),
        Err(NodeStateError::Canonical)
    ));
}

#[test]
fn per_node_watermark_scoping_quotas_and_compromise_epoch_bounds_defeat_cross_node_poisoning() {
    use std::collections::BTreeMap;
    use tatarus_node_state::{
        AuthoritativeTreeRecord, MAX_KEY_EPOCH, NodeStateVerifier, execute_compromise_resign_drill,
        execute_compromise_resign_from_authority,
    };

    let pki = TestPki::new();
    let node_a = spiffe("gateway", "node-a-poison");
    let node_b = spiffe("gateway", "node-b-honest");
    let signer_a = pki.enroll_node(&node_a, Some(pod(1)));
    let signer_b = pki.enroll_node(&node_b, Some(pod(2)));
    let revocations = NodeKeyRevocationList::new();

    // 1. CCA-008: Node A signs an inflated key_epoch state for Txn 42; Node B's
    //    genuine lower-epoch state for Txn 42 MUST still verify without false StateRollback!
    let mut verifier = NodeStateVerifier::with_quotas(64, 16);
    let honest_sub = Subject::User(UserHandle::from_bytes([0x42; 8]));
    let spoofed_sub = Subject::User(UserHandle::from_bytes([0xFE; 8]));
    verifier
        .bind_authoritative_txn(txn(42), honest_sub.clone(), NOW.plus(HOUR), NOW)
        .unwrap();

    // Cross-node Subject spoofing against authoritative Txn binding is rejected immediately.
    let mut bad_sub_from_a = tree_state(&node_a, Some(pod(1)), 42);
    bad_sub_from_a.sub = spoofed_sub;
    bad_sub_from_a = bad_sub_from_a.with_computed_digest().unwrap();
    let signed_bad_sub = signer_a.sign_tree_state(&bad_sub_from_a, NOW).unwrap();
    assert!(matches!(
        verifier.verify_and_advance(&signed_bad_sub, None, None, &pki.roots, &revocations, NOW),
        Err(NodeStateError::IdentityMismatch)
    ));

    let mut high_epoch_a = tree_state(&node_a, Some(pod(1)), 42);
    high_epoch_a.sub = honest_sub.clone();
    high_epoch_a.key_epoch = 500_000;
    high_epoch_a.revocation_seq = 9_999;
    high_epoch_a = high_epoch_a.with_computed_digest().unwrap();
    let signed_high_a = signer_a.sign_tree_state(&high_epoch_a, NOW).unwrap();
    verifier
        .verify_and_advance(&signed_high_a, None, None, &pki.roots, &revocations, NOW)
        .unwrap();

    let mut genuine_b = tree_state(&node_b, Some(pod(2)), 42);
    genuine_b.sub = honest_sub.clone();
    genuine_b.key_epoch = 1;
    genuine_b.revocation_seq = 10;
    genuine_b = genuine_b.with_computed_digest().unwrap();
    let signed_genuine_b = signer_b.sign_tree_state(&genuine_b, NOW).unwrap();
    verifier
        .verify_and_advance(&signed_genuine_b, None, None, &pki.roots, &revocations, NOW)
        .expect("Node A high-epoch state must not poison Node B watermark for same Txn");

    // 2. CCA-008: Flooding from Node A hits NodeQuotaExceeded at 16 without starving Node B!
    for i in 100..164_u16 {
        let st = tree_state(&node_a, Some(pod(1)), i)
            .with_computed_digest()
            .unwrap();
        let signed = signer_a.sign_tree_state(&st, NOW).unwrap();
        let res = verifier.verify_and_advance(&signed, None, None, &pki.roots, &revocations, NOW);
        if i < 115 {
            res.expect("first 15 additional watermarks up to 16 quota must succeed");
        } else {
            assert!(matches!(res, Err(NodeStateError::NodeQuotaExceeded { .. })));
        }
    }
    assert_eq!(verifier.tracked_trees_for_node(&node_a), 16);

    let new_b = tree_state(&node_b, Some(pod(2)), 200)
        .with_computed_digest()
        .unwrap();
    let signed_new_b = signer_b.sign_tree_state(&new_b, NOW).unwrap();
    verifier
        .verify_and_advance(&signed_new_b, None, None, &pki.roots, &revocations, NOW)
        .expect("Node B must still verify new Txns after Node A hits per-node quota");

    // 3. CCA-055:
    //    - `key_epoch = u64::MAX - 1` is refused by JCS (`>= 2^53`) before signing.
    //    - Maximum JCS-serializable `key_epoch = (1 << 53) - 1` (which on unpatched `main`
    //      overflowed I-JSON to `2^53` on `+ 1` *after* mutating `revocations`, or at
    //      `(1 << 53) - 2` pinned the replacement key at `2^53 - 1`) is refused by the
    //      non-authoritative drill (`>= MAX_KEY_EPOCH`) without mutating `revocations`.
    //    - Authoritative recovery refuses backdated `signed_at` when `ledger_observed_at`
    //      falls inside `suspected_compromise_since`, and derives replacement `key_epoch`
    //      strictly from `authoritative_key_epoch + 1` (< MAX_KEY_EPOCH).
    let repl_a = pki.enroll_node(&node_a, Some(pod(1)));
    let mut u64_max_state = tree_state(&node_a, Some(pod(1)), 76);
    u64_max_state.key_epoch = u64::MAX - 1;
    assert!(matches!(
        u64_max_state.with_computed_digest(),
        Err(NodeStateError::Canonical)
    ));

    let mut inflated = tree_state(&node_a, Some(pod(1)), 77);
    inflated.sub = honest_sub.clone();
    inflated.key_epoch = (1_u64 << 53) - 1;
    // Attacker backdates `signed_at` to NOW while compromise actually occurred at NOW + 5s
    // and ledger observed the forged state at NOW + 10s.
    inflated.signed_at = NOW;
    inflated.expires_at = NOW.plus(HOUR);
    inflated = inflated.with_computed_digest().unwrap();
    let signed_inflated = signer_a.sign_tree_state(&inflated, NOW).unwrap();

    let drill_now = NOW.plus(Duration::from_secs(30));
    let mut rev_drill = NodeKeyRevocationList::new();
    assert!(matches!(
        execute_compromise_resign_drill(
            std::slice::from_ref(&signed_inflated),
            &repl_a,
            &pki.roots,
            &mut rev_drill,
            drill_now,
        ),
        Err(NodeStateError::DrillPrecondition(_))
    ));
    assert_eq!(rev_drill.revoked_count(), 0);

    let mut auth_late_obs = BTreeMap::new();
    auth_late_obs.insert(
        txn(77),
        AuthoritativeTreeRecord {
            txn: txn(77),
            sub: honest_sub.clone(),
            authoritative_key_epoch: 4,
            ledger_observed_at: Some(NOW.plus(Duration::from_secs(10))),
            min_revocation_seq: 55,
            max_expires_at: NOW.plus(HOUR),
            tainted: false,
            state_digest: None,
        },
    );
    assert!(matches!(
        execute_compromise_resign_from_authority(
            std::slice::from_ref(&signed_inflated),
            &auth_late_obs,
            Some(NOW.plus(Duration::from_secs(5))),
            &repl_a,
            &pki.roots,
            &mut rev_drill,
            drill_now,
        ),
        Err(NodeStateError::CompromiseWindow)
    ));

    // When `ledger_observed_at` precedes the compromise window, authoritative recovery
    // discards the attacker's `u64::MAX - 1` epoch and emits bounded epoch `4 + 1 = 5`.
    auth_late_obs.get_mut(&txn(77)).unwrap().ledger_observed_at = Some(NOW);
    let (rebuilt, _) = execute_compromise_resign_from_authority(
        std::slice::from_ref(&signed_inflated),
        &auth_late_obs,
        Some(NOW.plus(Duration::from_secs(5))),
        &repl_a,
        &pki.roots,
        &mut rev_drill,
        drill_now,
    )
    .unwrap();
    let verified_rebuilt = verify_node_state(
        &rebuilt[0],
        Some(&node_a),
        &pki.roots,
        &rev_drill,
        drill_now,
    )
    .unwrap();
    assert_eq!(verified_rebuilt.state.key_epoch, 5);
    assert!(verified_rebuilt.state.key_epoch < MAX_KEY_EPOCH);
}

#[test]
fn a_revocation_list_never_grows_past_what_loads_again() {
    use tatarus_core::KeyId;
    use tatarus_node_state::MAX_REVOCATION_LIST_BYTES;
    use tatarus_trust::CertificateSerial;

    // Review of PR 162: `revoke` had no bound and `save_to_path` wrote any
    // size, so a list past 256 KiB saved and then never loaded again.
    let entry = |n: u32| {
        (
            KeyId::parse(&format!("{n:0>128}")).unwrap(),
            CertificateSerial::from_hex(&format!("{n:032x}")).unwrap(),
        )
    };
    let mut list = NodeKeyRevocationList::new();
    let mut held: u32 = 0;
    let refused = loop {
        let (key, serial) = entry(held);
        match list.revoke(key, serial) {
            Ok(()) => held += 1,
            Err(error) => break error,
        }
        assert!(held < 10_000, "the list never filled");
    };
    assert!(matches!(refused, NodeStateError::RevocationListFull));
    assert_eq!(list.revoked_count(), usize::try_from(held).unwrap());
    // Revoking a key already on the list grows nothing and is accepted.
    let (key, serial) = entry(0);
    list.revoke(key, serial).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("full.json");
    list.save_to_path(&path).unwrap();
    assert!(
        std::fs::metadata(&path).unwrap().len()
            <= u64::try_from(MAX_REVOCATION_LIST_BYTES).unwrap()
    );
    assert_eq!(NodeKeyRevocationList::load_from_path(&path).unwrap(), list);
}

#[test]
fn subject_and_taint_hold_for_a_tree_across_nodes_and_pods_without_a_binding() {
    use tatarus_node_state::NodeStateVerifier;

    // Review of PR 162: with watermarks per (Txn, node, pod), another node,
    // or another pod of the same node, could name another subject for the
    // tree, or clear its taint, unless an authoritative binding was
    // registered.
    let pki = TestPki::new();
    let node_a = spiffe("gateway", "node-a-taint");
    let node_b = spiffe("gateway", "node-b-taint");
    let signer_a = pki.enroll_node(&node_a, Some(pod(1)));
    let signer_a_new_pod = pki.enroll_node(&node_a, Some(pod(3)));
    let signer_b = pki.enroll_node(&node_b, Some(pod(2)));
    let revocations = NodeKeyRevocationList::new();
    let mut verifier = NodeStateVerifier::new();
    let state = |node: &SpiffeId, pod_uid: u8, sub: Subject, tainted: bool| {
        let mut st = tree_state(node, Some(pod(pod_uid)), 9);
        st.sub = sub;
        st.tainted = tainted;
        st.with_computed_digest().unwrap()
    };
    let mut verify = |signer: &NodeStateSigner, st: &TreeSecurityState| {
        let signed = signer.sign_tree_state(st, NOW).unwrap();
        verifier.verify_and_advance(&signed, None, None, &pki.roots, &revocations, NOW)
    };
    let other = Subject::User(UserHandle::from_bytes([0xEE; 8]));

    verify(&signer_a, &state(&node_a, 1, subject(), true)).unwrap();
    // Another node names another subject for the tree.
    assert!(matches!(
        verify(&signer_b, &state(&node_b, 2, other, true)),
        Err(NodeStateError::IdentityMismatch)
    ));
    // Another node, and another pod of the same node, clear the taint.
    assert!(matches!(
        verify(&signer_b, &state(&node_b, 2, subject(), false)),
        Err(NodeStateError::StateRollback)
    ));
    assert!(matches!(
        verify(&signer_a_new_pod, &state(&node_a, 3, subject(), false)),
        Err(NodeStateError::StateRollback)
    ));
    // The same subject, still tainted, verifies from any node.
    verify(&signer_b, &state(&node_b, 2, subject(), true)).unwrap();
}

#[test]
fn an_epoch_at_the_bound_never_becomes_a_watermark() {
    use tatarus_node_state::{MAX_KEY_EPOCH, NodeStateVerifier};

    // Review of PR 162 (CCA-055 residual): a compromised key's state at
    // epoch 2^53 - 1, accepted before the compromise was found, pinned the
    // watermark above the authoritative replacement at epoch 2.
    let pki = TestPki::new();
    let node = spiffe("gateway", "node-epoch-bound");
    let signer = pki.enroll_node(&node, Some(pod(5)));
    let revocations = NodeKeyRevocationList::new();
    let mut verifier = NodeStateVerifier::new();
    for epoch in [MAX_KEY_EPOCH, (1_u64 << 53) - 1] {
        let mut inflated = tree_state(&node, Some(pod(5)), 31);
        inflated.key_epoch = epoch;
        let inflated = inflated.with_computed_digest().unwrap();
        let signed = signer.sign_tree_state(&inflated, NOW).unwrap();
        assert!(matches!(
            verifier.verify_and_advance(&signed, None, None, &pki.roots, &revocations, NOW),
            Err(NodeStateError::EpochOutOfRange)
        ));
    }
    assert_eq!(verifier.tracked_trees(), 0);
    let mut replacement = tree_state(&node, Some(pod(5)), 31);
    replacement.key_epoch = 2;
    let replacement = replacement.with_computed_digest().unwrap();
    let signed = signer.sign_tree_state(&replacement, NOW).unwrap();
    verifier
        .verify_and_advance(&signed, None, None, &pki.roots, &revocations, NOW)
        .unwrap();
}

#[test]
fn a_watermark_set_by_a_revoked_key_does_not_refuse_its_replacement() {
    use tatarus_node_state::NodeStateVerifier;

    // Review of PR 162 (CCA-055 residual): the compromised key raised the
    // tree's epoch, the authoritative re-sign derives its epoch from the
    // ledger (lower), and the stateful verifier refused the replacement as
    // a rollback for as long as the watermark lived.
    let pki = TestPki::new();
    let node = spiffe("gateway", "node-rebased");
    let compromised = pki.enroll_node(&node, Some(pod(6)));
    let replacement = pki.enroll_node(&node, Some(pod(6)));
    let mut revocations = NodeKeyRevocationList::new();
    let mut verifier = NodeStateVerifier::new();

    let mut raised = tree_state(&node, Some(pod(6)), 61);
    raised.key_epoch = 999_999;
    raised.revocation_seq = 9_999;
    raised.tainted = true;
    let raised = raised.with_computed_digest().unwrap();
    let signed = compromised.sign_tree_state(&raised, NOW).unwrap();
    verifier
        .verify_and_advance(&signed, None, None, &pki.roots, &revocations, NOW)
        .unwrap();

    let mut rebuilt = tree_state(&node, Some(pod(6)), 61);
    rebuilt.key_epoch = 5;
    rebuilt.tainted = true;
    let rebuilt = rebuilt.with_computed_digest().unwrap();
    let signed_rebuilt = replacement.sign_tree_state(&rebuilt, NOW).unwrap();
    // While the compromised key stands, its watermark binds.
    assert!(matches!(
        verifier.verify_and_advance(&signed_rebuilt, None, None, &pki.roots, &revocations, NOW),
        Err(NodeStateError::StateRollback)
    ));
    revocations
        .revoke(compromised.key_id(), *compromised.serial())
        .unwrap();
    verifier
        .verify_and_advance(&signed_rebuilt, None, None, &pki.roots, &revocations, NOW)
        .unwrap();
    // The re-based watermark binds again, and the taint stays.
    let mut older = tree_state(&node, Some(pod(6)), 61);
    older.key_epoch = 4;
    older.tainted = true;
    let older = older.with_computed_digest().unwrap();
    let signed_older = replacement.sign_tree_state(&older, NOW).unwrap();
    assert!(matches!(
        verifier.verify_and_advance(&signed_older, None, None, &pki.roots, &revocations, NOW),
        Err(NodeStateError::StateRollback)
    ));
    let mut cleared = tree_state(&node, Some(pod(6)), 61);
    cleared.key_epoch = 6;
    let cleared = cleared.with_computed_digest().unwrap();
    let signed_cleared = replacement.sign_tree_state(&cleared, NOW).unwrap();
    assert!(matches!(
        verifier.verify_and_advance(&signed_cleared, None, None, &pki.roots, &revocations, NOW),
        Err(NodeStateError::StateRollback)
    ));
}

fn recovery_record(n: u16) -> tatarus_node_state::AuthoritativeTreeRecord {
    tatarus_node_state::AuthoritativeTreeRecord {
        txn: txn(n),
        sub: subject(),
        authoritative_key_epoch: 4,
        ledger_observed_at: Some(NOW),
        min_revocation_seq: 75,
        max_expires_at: NOW.plus(HOUR),
        tainted: true,
        state_digest: None,
    }
}

#[test]
fn recovery_requires_the_exact_active_tree_set_before_mutation() {
    use std::collections::BTreeMap;
    use tatarus_node_state::execute_compromise_resign_from_authority;
    let pki = TestPki::new();
    let node = spiffe("gateway", "node-snapshot");
    let old = pki.enroll_node(&node, Some(pod(1)));
    let new = pki.enroll_node(&node, Some(pod(1)));
    let states = [old
        .sign_tree_state(&tree_state(&node, Some(pod(1)), 1), NOW)
        .unwrap()];
    for authority in [
        BTreeMap::from([(txn(1), recovery_record(1)), (txn(2), recovery_record(2))]),
        BTreeMap::from([(txn(1), recovery_record(2))]),
    ] {
        let mut list = NodeKeyRevocationList::new();
        let result = execute_compromise_resign_from_authority(
            &states, &authority, None, &new, &pki.roots, &mut list, NOW,
        );
        assert!(matches!(result, Err(NodeStateError::DrillPrecondition(_))));
        assert_eq!(list.revoked_count(), 0);
    }
}

#[test]
fn recovery_never_reports_an_epoch_the_consumer_cannot_accept() {
    use std::collections::BTreeMap;
    use tatarus_node_state::{MAX_KEY_EPOCH, execute_compromise_resign_from_authority};
    let pki = TestPki::new();
    let node = spiffe("gateway", "node-epoch");
    let old = pki.enroll_node(&node, Some(pod(3)));
    let new = pki.enroll_node(&node, Some(pod(3)));
    let mut state = tree_state(&node, Some(pod(3)), 1);
    state.key_epoch = MAX_KEY_EPOCH - 1;
    let states = [old.sign_tree_state(&state, NOW).unwrap()];
    let mut record = recovery_record(1);
    record.authoritative_key_epoch = MAX_KEY_EPOCH - 1;
    let mut list = NodeKeyRevocationList::new();
    assert!(matches!(
        execute_compromise_resign_from_authority(
            &states,
            &BTreeMap::from([(txn(1), record)]),
            None,
            &new,
            &pki.roots,
            &mut list,
            NOW,
        ),
        Err(NodeStateError::DrillPrecondition(_))
    ));
    assert!(matches!(
        execute_compromise_resign_drill(&states, &new, &pki.roots, &mut list, NOW,),
        Err(NodeStateError::DrillPrecondition(_))
    ));
    assert_eq!(list.revoked_count(), 0);
}

#[test]
fn recovery_stale_writers_cannot_erase_a_durable_revocation() {
    let pki = TestPki::new();
    let node = spiffe("gateway", "node-retry");
    let a = pki.enroll_node(&node, Some(pod(1)));
    let b = pki.enroll_node(&node, Some(pod(2)));
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("revocations.json");
    let mut first = NodeKeyRevocationList::new();
    first.save_to_path(&path).unwrap();
    let mut stale = NodeKeyRevocationList::load_from_path(&path).unwrap();
    first.revoke(a.key_id(), *a.serial()).unwrap();
    first.save_to_path(&path).unwrap();
    stale.revoke(b.key_id(), *b.serial()).unwrap();
    assert!(stale.save_to_path(&path).is_err());
    let mut current = NodeKeyRevocationList::load_from_path(&path).unwrap();
    assert_eq!(current, first);
    current.revoke(b.key_id(), *b.serial()).unwrap();
    current.save_to_path(&path).unwrap();
    current.save_to_path(&path).unwrap();
    assert_eq!(
        NodeKeyRevocationList::load_from_path(&path).unwrap(),
        current
    );
}

#[test]
fn durable_recovery_keeps_the_old_key_revoked_across_failed_rebuild_and_retry() {
    use std::collections::BTreeMap;
    use tatarus_node_state::{NodeStateVerifier, RecoverySnapshot, revoke_and_recover_node};
    let pki = TestPki::new();
    let node = spiffe("gateway", "node-rotation");
    let old = pki.enroll_node(&node, Some(pod(1)));
    let new = pki.enroll_node(&node, Some(pod(2)));
    let foreign = pki.enroll_node(&spiffe("gateway", "another-node"), Some(pod(2)));
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("revocations.json");
    let since = NOW.plus(Duration::from_secs(10));
    let now = NOW.plus(Duration::from_secs(30));
    let active = [txn(1), txn(2)].into();
    let recover = |records: &BTreeMap<_, _>, signer| {
        revoke_and_recover_node(
            old.chain(),
            since,
            RecoverySnapshot {
                key: &old.key_id(),
                active: &active,
                records,
            },
            signer,
            &pki.roots,
            &path,
            now,
        )
    };
    let mut snapshot = BTreeMap::from([(txn(1), recovery_record(1)), (txn(2), recovery_record(2))]);
    assert!(matches!(
        recover(&snapshot, &new),
        Err(NodeStateError::Persistence(_))
    ));
    assert!(!path.exists());
    NodeKeyRevocationList::new().save_to_path(&path).unwrap();
    assert!(matches!(
        recover(&BTreeMap::from([(txn(1), recovery_record(1))]), &new),
        Err(NodeStateError::DrillPrecondition(_))
    ));
    snapshot.get_mut(&txn(2)).unwrap().ledger_observed_at = Some(since);
    assert!(matches!(
        recover(&snapshot, &new),
        Err(NodeStateError::CompromiseWindow)
    ));
    let disk = NodeKeyRevocationList::load_from_path(&path).unwrap();
    assert!(disk.is_revoked(&old.key_id(), old.serial()));
    assert_eq!(disk.revoked_count(), 1);
    let old_state = old
        .sign_tree_state(&tree_state(&node, Some(pod(1)), 1), now)
        .unwrap();
    assert!(matches!(
        verify_node_state(&old_state, Some(&node), &pki.roots, &disk, now),
        Err(NodeStateError::KeyRevoked { .. })
    ));
    snapshot.get_mut(&txn(2)).unwrap().ledger_observed_at = None;
    assert!(matches!(
        recover(&snapshot, &new),
        Err(NodeStateError::CompromiseWindow)
    ));
    snapshot.insert(txn(2), recovery_record(2));
    let unbound = pki.enroll_node(&node, None);
    for signer in [&old, &foreign, &unbound] {
        assert!(matches!(
            recover(&snapshot, signer),
            Err(NodeStateError::IdentityMismatch)
        ));
    }
    let batch = recover(&snapshot, &new).unwrap();
    assert_eq!(batch, recover(&snapshot, &new).unwrap());
    assert_eq!(batch.len(), snapshot.len());
    let mut verifier = NodeStateVerifier::new();
    for (signed, record) in batch.iter().zip(snapshot.values()) {
        let got = verifier
            .verify_and_advance(signed, Some(&node), None, &pki.roots, &disk, now)
            .unwrap();
        assert_eq!(got.state.txn, record.txn);
        assert_eq!(got.state.key_epoch, 5);
        assert_eq!(got.state.revocation_seq, 75);
        assert_eq!(got.state.pod_uid, Some(pod(2)));
        assert_eq!(got.state.sub, record.sub);
        assert!(got.state.tainted);
    }
    assert_eq!(NodeKeyRevocationList::load_from_path(&path).unwrap(), disk);
    let mut rejected = disk;
    rejected.revoke(new.key_id(), *new.serial()).unwrap();
    rejected.save_to_path(&path).unwrap();
    assert!(matches!(
        recover(&snapshot, &new),
        Err(NodeStateError::KeyRevoked { .. })
    ));
    assert_eq!(
        NodeKeyRevocationList::load_from_path(&path).unwrap(),
        rejected
    );
}

#[test]
fn durable_recovery_times_the_complete_local_rehearsal() {
    use std::collections::BTreeMap;
    use std::time::Instant;
    use tatarus_node_state::{NodeStateVerifier, RecoverySnapshot, revoke_and_recover_node};
    let pki = TestPki::new();
    let node = spiffe("gateway", "node-rehearsal");
    let old = pki.enroll_node(&node, Some(pod(1)));
    let new = pki.enroll_node(&node, Some(pod(2)));
    let path = pki._dir.path().join("revocations.json");
    NodeKeyRevocationList::new().save_to_path(&path).unwrap();
    let since = NOW.plus(Duration::from_secs(1));
    let now = NOW.plus(Duration::from_secs(5));
    let records: BTreeMap<_, _> = (0..128).map(|n| (txn(n), recovery_record(n))).collect();
    let originals: Vec<_> = (0..128)
        .map(|n| {
            old.sign_tree_state(
                &tree_state(&node, Some(pod(1)), n)
                    .with_computed_digest()
                    .unwrap(),
                NOW,
            )
            .unwrap()
        })
        .collect();
    let active = (0..128).map(txn).collect();
    let snapshot = RecoverySnapshot {
        key: &old.key_id(),
        active: &active,
        records: &records,
    };
    let start = Instant::now();
    let signed =
        revoke_and_recover_node(old.chain(), since, snapshot, &new, &pki.roots, &path, now)
            .unwrap();
    let disk = NodeKeyRevocationList::load_from_path(&path).unwrap();
    let mut verifier = NodeStateVerifier::new();
    assert_eq!(signed.len(), records.len());
    for (old_state, new_state) in originals.iter().zip(&signed) {
        assert!(matches!(
            verifier.verify_and_advance(old_state, Some(&node), None, &pki.roots, &disk, now),
            Err(NodeStateError::KeyRevoked { .. })
        ));
        let state = verifier
            .verify_and_advance(new_state, Some(&node), None, &pki.roots, &disk, now)
            .unwrap();
        assert!(state.state.tainted);
    }
    assert_eq!(verifier.tracked_trees(), records.len());
    #[allow(clippy::print_stderr)]
    {
        eprintln!(
            "local_recovery trees={} elapsed_us={}",
            signed.len(),
            start.elapsed().as_micros()
        );
    }
}

#[cfg(unix)]
#[test]
fn concurrent_writers_cannot_publish_disjoint_revocation_lists() {
    use std::sync::Barrier;
    let pki = TestPki::new();
    let node = spiffe("gateway", "node-conflict");
    let path = pki._dir.path().join("revocations.json");
    NodeKeyRevocationList::new().save_to_path(&path).unwrap();
    let barrier = Barrier::new(2);
    let candidate = |n| {
        let signer = pki.enroll_node(&node, Some(pod(n)));
        let mut list = NodeKeyRevocationList::load_from_path(&path).unwrap();
        list.revoke(signer.key_id(), *signer.serial()).unwrap();
        list
    };
    let (one, two) = (candidate(1), candidate(2));
    let attempt = |list: &NodeKeyRevocationList| {
        barrier.wait();
        list.save_to_path(&path)
    };
    let results = std::thread::scope(|scope| {
        let writer = scope.spawn(|| attempt(&one));
        let second = attempt(&two);
        (writer.join().unwrap(), second)
    });
    let stored = NodeKeyRevocationList::load_from_path(&path).unwrap();
    match results {
        (Ok(()), Err(NodeStateError::StateRollback)) => assert_eq!(stored, one),
        (Err(NodeStateError::StateRollback), Ok(())) => assert_eq!(stored, two),
        other => panic!("unexpected concurrent write results {other:?}"),
    }
}
