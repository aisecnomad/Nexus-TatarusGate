//! Regression tests for per-call approval binding and single-use approval-bound
//! delegation tokens (`CCA-005`, `NTG-SWARM-002`, `TG-AUD-019`): the broker
//! recomputes the approval digest `H` from each call's own action digest, never
//! accepts a caller echo as the expected value, and redeems an approval-bound
//! delegation token at most once.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{BackendName, Reason, Sha256Digest, Subject, UnixMillis};
use tatarus_vault::{
    CallHandleProof, CallerRole, CredentialKind, DelegationTokenProof, ExternalVaultKind,
    InMemoryExternalVault, MAX_REF_LEN, MAX_TRACKED_PER_TENANT, ReleaseOutcome, ReleaseProof,
    RouteKind, StoredVaultSecret, VaultBroker, VaultDenyReason, VaultError, VaultSecretRef,
    VerifiedCredentialReleaseRequest, compute_call_approval_digest,
};

mod common;
use common::ProofIssuer;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

/// Test-only transcript commitment (distinct inputs map to distinct 32-byte digests).
fn deterministic_digest(transcript: &[u8]) -> Sha256Digest {
    let mut acc = [0_u8; 32];
    for chunk in transcript.chunks(32) {
        for (slot, &b) in acc.iter_mut().zip(chunk) {
            *slot = slot.wrapping_mul(31).wrapping_add(b);
        }
    }
    Sha256Digest::from_bytes(acc)
}

fn backend() -> BackendName {
    BackendName::parse("stripe-api").unwrap()
}

fn secret_ref() -> VaultSecretRef {
    VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        "tenant-a",
        "prod/stripe/api-key",
    )
    .expect("valid secret ref")
}

fn vault_with_secret(sref: &VaultSecretRef) -> InMemoryExternalVault {
    let mut vault = InMemoryExternalVault::new();
    vault.insert(
        sref.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "ephemeral".to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at: T0.plus(Duration::from_secs(300)),
        },
    );
    vault
}

fn action(byte: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([byte; 32])
}

/// The digest `H` an approver would sign for `action_digest` on this route.
fn approval_for(sref: &VaultSecretRef, action_digest: &Sha256Digest) -> Sha256Digest {
    compute_call_approval_digest(
        sref.tenant_id(),
        &backend(),
        sref,
        action_digest,
        deterministic_digest,
    )
}

/// Issues a delegation token that carries `approval_digest` and gives back
/// the text its holder presents.
fn token(
    issuer: &mut ProofIssuer,
    id: &str,
    expires_at: UnixMillis,
    approval_digest: Option<Sha256Digest>,
) -> String {
    issuer.issue(ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: id.to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: "tenant-a".to_owned(),
        audience: backend(),
        expires_at,
        approval_digest,
    }))
}

/// Issues a call handle that carries `approval_digest` and gives back the
/// text its holder presents.
fn handle(
    issuer: &mut ProofIssuer,
    id: &str,
    expires_at: UnixMillis,
    approval_digest: Option<Sha256Digest>,
) -> String {
    issuer.issue(ReleaseProof::CallHandle(CallHandleProof {
        handle_id: id.to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: "tenant-a".to_owned(),
        target_backend: backend(),
        expires_at,
        approval_digest,
    }))
}

/// Presents `presented` as a gateway would: the crate verifies it through the
/// issuer's port, and the broker decides, both at `T0`.
fn release(
    broker: &mut VaultBroker,
    vault: &mut InMemoryExternalVault,
    issuer: &ProofIssuer,
    sref: &VaultSecretRef,
    presented: &str,
    echo: Option<Sha256Digest>,
    action_digest: Option<Sha256Digest>,
) -> ReleaseOutcome {
    let target = backend();
    broker.release_for_egress_verified(
        VerifiedCredentialReleaseRequest {
            caller_role: CallerRole::EgressGateway,
            route_kind: RouteKind::ToolBackend,
            target_backend: &target,
            requires_brokered_credential: true,
            secret_ref: Some(sref),
            proof: issuer.verify(presented, T0),
            required_approval_digest: echo,
            action_digest,
        },
        vault,
        T0,
    )
}

fn assert_digest_denied(outcome: &ReleaseOutcome) {
    assert!(
        matches!(
            outcome,
            ReleaseOutcome::Denied {
                http_status: 403,
                detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
                ..
            }
        ),
        "expected 403 MissingOrMismatchedApprovalDigest, got {outcome:?}"
    );
}

/// A broker whose route needs approval but pins no digest (require-only mode).
fn require_only_broker(sref: &VaultSecretRef) -> VaultBroker {
    let mut broker = VaultBroker::default().with_approval_hasher(deterministic_digest);
    broker.require_approval_for_route(backend(), sref);
    broker
}

#[test]
fn a_proof_for_action_a_releases_for_a_is_refused_for_b_and_is_single_use() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = require_only_broker(&sref);
    let (a, b) = (action(0xA1), action(0xB2));
    let proof = token(
        &mut issuer,
        "jti_approved",
        T0.plus(Duration::from_secs(60)),
        Some(approval_for(&sref, &a)),
    );

    // Action B: the recomputed H differs from the one the approver signed.
    for echo in [None, Some(approval_for(&sref, &a))] {
        let out = release(
            &mut broker,
            &mut vault,
            &issuer,
            &sref,
            &proof,
            echo,
            Some(b),
        );
        assert_digest_denied(&out);
    }
    assert_eq!(vault.fetch_count, 0, "refusals must not reach the vault");

    // Action A releases once.
    let out = release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &proof,
        None,
        Some(a),
    );
    assert!(matches!(out, ReleaseOutcome::Released { .. }), "{out:?}");

    // The same token_id is refused on a second release, even for action A.
    let fetches = vault.fetch_count;
    let out = release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &proof,
        None,
        Some(a),
    );
    assert!(
        matches!(
            out,
            ReleaseOutcome::Denied {
                http_status: 401,
                detail: VaultDenyReason::ConsumedDelegationToken,
                ..
            }
        ),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, fetches);
}

#[test]
fn a_require_only_route_without_a_recomputable_digest_denies_even_when_the_echo_matches() {
    let sref = secret_ref();
    let a = action(0xA1);
    let h_a = approval_for(&sref, &a);
    let mut issuer = ProofIssuer::new();
    let proof = token(
        &mut issuer,
        "jti_echo",
        T0.plus(Duration::from_secs(60)),
        Some(h_a),
    );

    // 1. Hasher configured but the request carries no action data.
    let mut vault = vault_with_secret(&sref);
    let mut broker = require_only_broker(&sref);
    assert_digest_denied(&release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &proof,
        Some(h_a),
        None,
    ));

    // 2. Action data present but no hasher configured on the broker.
    let mut unhashed = VaultBroker::default();
    unhashed.require_approval_for_route(backend(), &sref);
    assert_digest_denied(&release(
        &mut unhashed,
        &mut vault,
        &issuer,
        &sref,
        &proof,
        Some(h_a),
        Some(a),
    ));

    // 3. A caller echo that equals the proof digest but not the recomputed H.
    let forged = Sha256Digest::from_bytes([0xEE; 32]);
    let forged_proof = token(
        &mut issuer,
        "jti_forged",
        T0.plus(Duration::from_secs(60)),
        Some(forged),
    );
    assert_digest_denied(&release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &forged_proof,
        Some(forged),
        Some(a),
    ));

    // 4. A matching echo cannot override a missing proof digest.
    let bare = token(
        &mut issuer,
        "jti_bare",
        T0.plus(Duration::from_secs(60)),
        None,
    );
    assert_digest_denied(&release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &bare,
        Some(h_a),
        Some(a),
    ));

    assert_eq!(vault.fetch_count, 0, "refusals must not reach the vault");
}

#[test]
fn a_pinned_digest_also_requires_the_recomputed_digest_to_match_the_pin() {
    let sref = secret_ref();
    let (a, b) = (action(0xA1), action(0xB2));
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = VaultBroker::default().with_approval_hasher(deterministic_digest);
    let pinned = broker.bind_route_approval_action_with(backend(), &sref, &a, deterministic_digest);
    // Even a proof carrying the pinned digest is refused for another action,
    // or with no action data at all: the pin is not a static pass.
    let proof = token(
        &mut issuer,
        "jti_pin",
        T0.plus(Duration::from_secs(60)),
        Some(pinned),
    );
    for presented in [None, Some(b)] {
        let out = release(
            &mut broker,
            &mut vault,
            &issuer,
            &sref,
            &proof,
            None,
            presented,
        );
        assert_digest_denied(&out);
    }
    assert_eq!(vault.fetch_count, 0);
    let out = release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &proof,
        None,
        Some(a),
    );
    assert!(matches!(out, ReleaseOutcome::Released { .. }), "{out:?}");
}

#[test]
fn a_token_without_an_approval_digest_stays_reusable_on_a_route_without_approval() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = VaultBroker::default();
    let proof = token(
        &mut issuer,
        "jti_plain",
        T0.plus(Duration::from_secs(60)),
        None,
    );
    for _ in 0..3 {
        let out = release(&mut broker, &mut vault, &issuer, &sref, &proof, None, None);
        assert!(matches!(out, ReleaseOutcome::Released { .. }), "{out:?}");
    }
}

#[test]
fn a_consumed_call_handle_never_shadows_a_token_with_the_same_identifier() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = VaultBroker::default();
    let expires_at = T0.plus(Duration::from_secs(60));
    let h = approval_for(&sref, &action(1));
    let first = handle(&mut issuer, "shared-id", expires_at, None);
    let out = release(&mut broker, &mut vault, &issuer, &sref, &first, None, None);
    assert!(matches!(out, ReleaseOutcome::Released { .. }), "{out:?}");
    let second = token(&mut issuer, "shared-id", expires_at, Some(h));
    let out = release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &second,
        Some(h),
        None,
    );
    assert!(matches!(out, ReleaseOutcome::Released { .. }), "{out:?}");
}

#[test]
fn malformed_token_identifiers_are_denied_before_the_vault_is_contacted() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = VaultBroker::default();
    let h = approval_for(&sref, &action(1));
    for id in [String::new(), "x".repeat(MAX_REF_LEN + 1)] {
        let proof = token(&mut issuer, &id, T0.plus(Duration::from_secs(60)), Some(h));
        let out = release(
            &mut broker,
            &mut vault,
            &issuer,
            &sref,
            &proof,
            Some(h),
            None,
        );
        assert!(
            matches!(
                out,
                ReleaseOutcome::Denied {
                    http_status: 403,
                    reason: Reason::PolicyError,
                    detail: VaultDenyReason::MalformedProof,
                }
            ),
            "{out:?}"
        );
    }
    assert_eq!(vault.fetch_count, 0);
}

#[test]
fn a_full_tenant_share_fails_closed_for_tokens_and_never_evicts_a_consumed_token() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = VaultBroker::default();
    let expires_at = T0.plus(Duration::from_secs(60));
    let h = approval_for(&sref, &action(1));

    let t1 = token(&mut issuer, "t1", expires_at, Some(h));
    let out = release(&mut broker, &mut vault, &issuer, &sref, &t1, Some(h), None);
    assert!(matches!(out, ReleaseOutcome::Released { .. }), "{out:?}");
    for i in 1..MAX_TRACKED_PER_TENANT {
        let filler = token(&mut issuer, &format!("filler-{i}"), expires_at, Some(h));
        let out = release(
            &mut broker,
            &mut vault,
            &issuer,
            &sref,
            &filler,
            Some(h),
            None,
        );
        assert!(matches!(out, ReleaseOutcome::Released { .. }), "filler {i}");
    }

    let fetches = vault.fetch_count;
    let fresh = token(&mut issuer, "fresh", expires_at, Some(h));
    let out = release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &fresh,
        Some(h),
        None,
    );
    let ReleaseOutcome::Outage(o) = out else {
        panic!("expected fail-closed 503 for a full tenant share, got {out:?}");
    };
    assert_eq!(o.http_status, 503);
    assert_eq!(o.detail, VaultError::TenantTrackerShareFull);
    assert_eq!(vault.fetch_count, fetches);

    let out = release(&mut broker, &mut vault, &issuer, &sref, &t1, Some(h), None);
    assert!(
        matches!(
            out,
            ReleaseOutcome::Denied {
                detail: VaultDenyReason::ConsumedDelegationToken,
                ..
            }
        ),
        "{out:?}"
    );
}

#[test]
fn a_pin_refuses_another_action_even_when_the_proof_was_approved_for_it() {
    // The proof's digest equals the H recomputed for action B, so only the pin
    // (derived from action A) can refuse it.
    let sref = secret_ref();
    let (a, b) = (action(0xA1), action(0xB2));
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = VaultBroker::default().with_approval_hasher(deterministic_digest);
    broker.bind_route_approval_action_with(backend(), &sref, &a, deterministic_digest);
    let proof = token(
        &mut issuer,
        "jti_b",
        T0.plus(Duration::from_secs(60)),
        Some(approval_for(&sref, &b)),
    );
    assert_digest_denied(&release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &proof,
        None,
        Some(b),
    ));
    assert_eq!(vault.fetch_count, 0);
}

#[test]
fn a_caller_echo_can_only_tighten_the_recomputed_digest() {
    // The proof was approved for action B and the call is action B, but the
    // caller's echo names action A's digest: the release is refused.
    let sref = secret_ref();
    let (a, b) = (action(0xA1), action(0xB2));
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = require_only_broker(&sref);
    let proof = token(
        &mut issuer,
        "jti_b",
        T0.plus(Duration::from_secs(60)),
        Some(approval_for(&sref, &b)),
    );
    let echo = Some(approval_for(&sref, &a));
    assert_digest_denied(&release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &proof,
        echo,
        Some(b),
    ));
    assert_eq!(vault.fetch_count, 0);
    // Without the conflicting echo the same proof releases for action B.
    let out = release(
        &mut broker,
        &mut vault,
        &issuer,
        &sref,
        &proof,
        None,
        Some(b),
    );
    assert!(matches!(out, ReleaseOutcome::Released { .. }), "{out:?}");
}

#[test]
fn an_approval_bound_token_is_single_use_even_on_a_route_without_approval() {
    // A token that carries H stands for one approved action wherever it is
    // presented, so a route that ignores the digest still spends it.
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = VaultBroker::default();
    let h = approval_for(&sref, &action(1));
    let proof = token(
        &mut issuer,
        "jti_bound",
        T0.plus(Duration::from_secs(60)),
        Some(h),
    );
    let out = release(&mut broker, &mut vault, &issuer, &sref, &proof, None, None);
    assert!(matches!(out, ReleaseOutcome::Released { .. }), "{out:?}");
    let out = release(&mut broker, &mut vault, &issuer, &sref, &proof, None, None);
    assert!(
        matches!(
            out,
            ReleaseOutcome::Denied {
                http_status: 401,
                detail: VaultDenyReason::ConsumedDelegationToken,
                ..
            }
        ),
        "{out:?}"
    );
}

#[test]
fn a_reusable_token_with_a_malformed_identifier_is_refused() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = VaultBroker::default();
    for id in [String::new(), "x".repeat(MAX_REF_LEN + 1)] {
        let proof = token(&mut issuer, &id, T0.plus(Duration::from_secs(60)), None);
        let out = release(&mut broker, &mut vault, &issuer, &sref, &proof, None, None);
        assert!(
            matches!(
                out,
                ReleaseOutcome::Denied {
                    http_status: 403,
                    detail: VaultDenyReason::MalformedProof,
                    ..
                }
            ),
            "{out:?}"
        );
    }
    assert_eq!(vault.fetch_count, 0);
}
