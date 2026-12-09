//! Regression tests for the bounded consumed-call-handle tracker (`CCA-015`,
//! `NTG-SWARM-002`, `TG-AUD-019`): a full tracker, or a tenant's full share of
//! it, fails closed instead of evicting a live entry; a proof cannot claim a
//! life past the mint bound; the tracker's clock never runs backwards; and
//! malformed handle identifiers are refused.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{BackendName, Reason, Subject, UnixMillis};
use tatarus_vault::{
    CallHandleClaims, CallerRole, CredentialKind, DelegationTokenClaims, ExternalVaultKind,
    InMemoryExternalVault, MAX_REF_LEN, MAX_SINGLE_USE_PROOF_LIFETIME, MAX_TRACKED_CALL_HANDLES,
    MAX_TRACKED_PER_TENANT, ProofClaims, ReleaseOutcome, ReleaseProof, ReleaseProofVerifier,
    RouteKind, StoredVaultSecret, VaultBroker, VaultDenyReason, VaultError, VaultSecretRef,
    VerifiedCredentialReleaseRequest, VerifiedReleaseProof,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

/// A verifier that states fixed claims for any presented proof: the trust
/// anchor of these tests, standing in for signature verification.
struct Claims(ProofClaims);

impl ReleaseProofVerifier for Claims {
    fn verify_proof(&self, _raw_proof: &str, _now: UnixMillis) -> Option<ProofClaims> {
        Some(self.0.clone())
    }
}

/// The sealed proof of `claims`, as the broker takes it.
fn sealed(claims: ProofClaims) -> VerifiedReleaseProof {
    VerifiedReleaseProof::verify(&Claims(claims), "presented-proof", UnixMillis::EPOCH).unwrap()
}
const TENANT_A: &str = "tenant-a";
const TENANT_B: &str = "tenant-b";

fn backend() -> BackendName {
    BackendName::parse("stripe-api").unwrap()
}

fn secret_ref_for(tenant: &str) -> VaultSecretRef {
    VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        tenant,
        "prod/stripe/api-key",
    )
    .expect("valid secret ref")
}

fn secret_ref() -> VaultSecretRef {
    secret_ref_for(TENANT_A)
}

fn vault_with_secrets(srefs: &[&VaultSecretRef]) -> InMemoryExternalVault {
    let mut vault = InMemoryExternalVault::new();
    for sref in srefs {
        vault.insert(
            (*sref).clone(),
            StoredVaultSecret {
                header_name: "authorization".to_owned(),
                header_prefix: "Bearer".to_owned(),
                secret: "ephemeral".to_owned(),
                kind: CredentialKind::ShortLivedAccessToken,
                expires_at: T0.plus(Duration::from_secs(300)),
            },
        );
    }
    vault
}

fn vault_with_secret(sref: &VaultSecretRef) -> InMemoryExternalVault {
    vault_with_secrets(&[sref])
}

fn handle_for(tenant: &str, id: &str, expires_at: UnixMillis) -> VerifiedReleaseProof {
    sealed(ProofClaims::CallHandle(CallHandleClaims {
        handle_id: id.to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: tenant.to_owned(),
        target_backend: backend(),
        expires_at,
        revoked: false,
        already_consumed: false,
        approval_digest: None,
    }))
}

fn handle(id: &str, expires_at: UnixMillis) -> VerifiedReleaseProof {
    handle_for(TENANT_A, id, expires_at)
}

fn release(
    broker: &mut VaultBroker,
    vault: &mut InMemoryExternalVault,
    sref: &VaultSecretRef,
    proof: &VerifiedReleaseProof,
    route_kind: RouteKind,
    now: UnixMillis,
) -> ReleaseOutcome {
    let target = backend();
    broker.release_for_egress_verified(
        &VerifiedCredentialReleaseRequest {
            caller_role: CallerRole::EgressGateway,
            route_kind,
            target_backend: &target,
            requires_brokered_credential: true,
            secret_ref: Some(sref),
            proof: Some(proof),
            required_approval_digest: None,
            action_digest: None,
        },
        vault,
        now,
    )
}

fn released(outcome: &ReleaseOutcome) -> bool {
    matches!(outcome, ReleaseOutcome::Released { .. })
}

fn denied_with(outcome: &ReleaseOutcome, status: u16, why: VaultDenyReason) -> bool {
    matches!(
        outcome,
        ReleaseOutcome::Denied { http_status, detail, .. } if *http_status == status && *detail == why
    )
}

/// Redeems `count` handles of `tenant`, all expiring at `expires_at`, at `T0`.
fn fill_tracker(
    broker: &mut VaultBroker,
    vault: &mut InMemoryExternalVault,
    tenant: &str,
    count: usize,
    expires_at: UnixMillis,
) {
    let sref = secret_ref_for(tenant);
    for i in 0..count {
        let proof = handle_for(tenant, &format!("filler-{i}"), expires_at);
        let out = release(broker, vault, &sref, &proof, RouteKind::ToolBackend, T0);
        assert!(released(&out), "{tenant} filler {i}: {out:?}");
    }
}

fn assert_outage(outcome: &ReleaseOutcome, detail: &VaultError) {
    let ReleaseOutcome::Outage(o) = outcome else {
        panic!("expected a fail-closed 503 ({detail}), got {outcome:?}");
    };
    assert_eq!(o.http_status, 503);
    assert!(o.retry_after_secs >= 1);
    assert_eq!(o.reason, Reason::DependencyUnavailable);
    assert_eq!(&o.detail, detail);
}

#[test]
fn the_per_tenant_share_is_half_of_the_tracker() {
    assert_eq!(
        MAX_TRACKED_PER_TENANT.saturating_mul(2),
        MAX_TRACKED_CALL_HANDLES
    );
}

#[test]
fn full_tracker_fails_closed_and_never_evicts_a_live_consumed_handle() {
    let (sref_a, sref_b) = (secret_ref_for(TENANT_A), secret_ref_for(TENANT_B));
    let mut vault = vault_with_secrets(&[&sref_a, &sref_b]);
    let mut broker = VaultBroker::default();
    let expires_at = T0.plus(Duration::from_secs(60));

    // H1 is redeemed first, so it is the earliest-expiring entry in the tracker.
    let h1 = handle("h1", expires_at);
    let first = release(
        &mut broker,
        &mut vault,
        &sref_a,
        &h1,
        RouteKind::ToolBackend,
        T0,
    );
    assert!(released(&first));
    // Two tenants, each at its share, fill the whole tracker.
    fill_tracker(
        &mut broker,
        &mut vault,
        TENANT_A,
        MAX_TRACKED_PER_TENANT - 1,
        expires_at,
    );
    fill_tracker(
        &mut broker,
        &mut vault,
        TENANT_B,
        MAX_TRACKED_PER_TENANT,
        expires_at,
    );

    // The tracker is full of live entries: a new handle must be refused with a
    // retryable 503 and must not reach the vault.
    let fetches = vault.fetch_count;
    for route_kind in [RouteKind::ToolBackend, RouteKind::ModelProvider] {
        let fresh = handle("fresh", expires_at);
        let outcome = release(&mut broker, &mut vault, &sref_a, &fresh, route_kind, T0);
        assert_outage(&outcome, &VaultError::CallHandleTrackerFull);
    }
    assert_eq!(vault.fetch_count, fetches);

    // H1 must still be refused as consumed (it was not evicted to make room).
    let again = release(
        &mut broker,
        &mut vault,
        &sref_a,
        &h1,
        RouteKind::ToolBackend,
        T0,
    );
    assert!(
        denied_with(&again, 401, VaultDenyReason::ConsumedCallHandle),
        "{again:?}"
    );
    assert_eq!(vault.fetch_count, fetches);
}

#[test]
fn one_tenant_cannot_fill_the_tracker_for_another() {
    // The review's probe: one tenant redeems handle after handle. Once it holds
    // its share it is refused with a retryable 503, and another tenant's fresh
    // handle is still released.
    let (sref_a, sref_b) = (secret_ref_for(TENANT_A), secret_ref_for(TENANT_B));
    let mut vault = vault_with_secrets(&[&sref_a, &sref_b]);
    let mut broker = VaultBroker::default();
    let expires_at = T0.plus(Duration::from_secs(60));
    fill_tracker(
        &mut broker,
        &mut vault,
        TENANT_A,
        MAX_TRACKED_PER_TENANT,
        expires_at,
    );

    let fetches = vault.fetch_count;
    let more = handle_for(TENANT_A, "one-more", expires_at);
    let out = release(
        &mut broker,
        &mut vault,
        &sref_a,
        &more,
        RouteKind::ToolBackend,
        T0,
    );
    assert_outage(&out, &VaultError::TenantTrackerShareFull);
    assert_eq!(
        vault.fetch_count, fetches,
        "a refusal must not reach the vault"
    );

    let other = handle_for(TENANT_B, "fresh", expires_at);
    let out = release(
        &mut broker,
        &mut vault,
        &sref_b,
        &other,
        RouteKind::ToolBackend,
        T0,
    );
    assert!(released(&out), "{out:?}");
}

#[test]
fn expired_entries_free_tracker_capacity_at_their_expiry() {
    let (sref_a, sref_b) = (secret_ref_for(TENANT_A), secret_ref_for(TENANT_B));
    let mut vault = vault_with_secrets(&[&sref_a, &sref_b]);
    let mut broker = VaultBroker::default();
    let expiry = T0.plus(Duration::from_secs(30));
    fill_tracker(
        &mut broker,
        &mut vault,
        TENANT_A,
        MAX_TRACKED_PER_TENANT,
        expiry,
    );
    fill_tracker(
        &mut broker,
        &mut vault,
        TENANT_B,
        MAX_TRACKED_PER_TENANT,
        expiry,
    );

    // One millisecond before the fillers expire the tracker is still full.
    let just_before = expiry.minus(Duration::from_millis(1));
    let early = handle("early", expiry.plus(Duration::from_secs(30)));
    let out = release(
        &mut broker,
        &mut vault,
        &sref_a,
        &early,
        RouteKind::ToolBackend,
        just_before,
    );
    assert_outage(&out, &VaultError::CallHandleTrackerFull);

    // At their expiry they are gone, and each tenant's share is given back.
    let fresh = handle("fresh", expiry.plus(Duration::from_secs(30)));
    let out = release(
        &mut broker,
        &mut vault,
        &sref_a,
        &fresh,
        RouteKind::ToolBackend,
        expiry,
    );
    assert!(released(&out), "{out:?}");
    fill_tracker_at(
        &mut broker,
        &mut vault,
        TENANT_A,
        MAX_TRACKED_PER_TENANT - 1,
        expiry,
    );
}

/// As [`fill_tracker`], at `now`, with handles that live 30 s from `now`.
fn fill_tracker_at(
    broker: &mut VaultBroker,
    vault: &mut InMemoryExternalVault,
    tenant: &str,
    count: usize,
    now: UnixMillis,
) {
    let sref = secret_ref_for(tenant);
    for i in 0..count {
        let proof = handle_for(
            tenant,
            &format!("refill-{i}"),
            now.plus(Duration::from_secs(30)),
        );
        let out = release(broker, vault, &sref, &proof, RouteKind::ToolBackend, now);
        assert!(released(&out), "{tenant} refill {i}: {out:?}");
    }
}

#[test]
fn a_single_use_proof_cannot_claim_a_life_past_the_mint_bound() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let bound = T0.plus(MAX_SINGLE_USE_PROOF_LIFETIME);
    // CR-18: the mint bound plus the token verifier's one second of skew,
    // not the heartbeat's 500 ms. A proof minted for the full 60 s by a node
    // one second ahead of this one claims 61 s here and must be released.
    assert_eq!(MAX_SINGLE_USE_PROOF_LIFETIME, Duration::from_secs(61));

    // A day-long handle would hold its tracker entry for a day.
    for (id, expires_at) in [
        ("day", T0.plus(Duration::from_secs(24 * 60 * 60))),
        ("just-past", bound.plus(Duration::from_millis(1))),
    ] {
        let proof = handle(id, expires_at);
        let out = release(
            &mut broker,
            &mut vault,
            &sref,
            &proof,
            RouteKind::ToolBackend,
            T0,
        );
        assert!(
            denied_with(&out, 401, VaultDenyReason::ProofOutlivesMintBound),
            "{id}: {out:?}"
        );
        let token = approval_token(id, expires_at);
        let out = release(
            &mut broker,
            &mut vault,
            &sref,
            &token,
            RouteKind::ToolBackend,
            T0,
        );
        assert!(
            denied_with(&out, 401, VaultDenyReason::ProofOutlivesMintBound),
            "{id}: {out:?}"
        );
    }
    assert_eq!(vault.fetch_count, 0, "refusals must not reach the vault");

    // A proof that lives exactly to the bound is released: the one minted for
    // the full 60 s by a node a second ahead.
    let at_bound = handle("at-bound", bound);
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &at_bound,
        RouteKind::ToolBackend,
        T0,
    );
    assert!(released(&out), "{out:?}");
}

/// An approval-bound delegation token of tenant A: single-use on every route.
fn approval_token(id: &str, expires_at: UnixMillis) -> VerifiedReleaseProof {
    sealed(ProofClaims::DelegationToken(DelegationTokenClaims {
        token_id: id.to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: TENANT_A.to_owned(),
        audience: backend(),
        expires_at,
        revoked: false,
        approval_digest: Some(tatarus_core::Sha256Digest::from_bytes([0x5A; 32])),
    }))
}

#[test]
fn a_clock_that_runs_backwards_does_not_bring_back_an_evicted_proof() {
    // The review's probe: P is redeemed at T0; a call at P's expiry + 1 ms
    // evicts it; P presented again at its expiry - 1 ms must not be released.
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let expiry = T0.plus(Duration::from_secs(60));
    for proof in [
        handle("p-handle", expiry),
        approval_token("p-token", expiry),
    ] {
        let mut broker_for_proof = VaultBroker::default();
        let first = release(
            &mut broker_for_proof,
            &mut vault,
            &sref,
            &proof,
            RouteKind::ToolBackend,
            T0,
        );
        assert!(released(&first), "{first:?}");
        let later = expiry.plus(Duration::from_millis(1));
        let other = handle("other", later.plus(Duration::from_secs(30)));
        let out = release(
            &mut broker_for_proof,
            &mut vault,
            &sref,
            &other,
            RouteKind::ToolBackend,
            later,
        );
        assert!(released(&out), "{out:?}");

        let fetches = vault.fetch_count;
        let earlier = expiry.minus(Duration::from_millis(1));
        let replay = release(
            &mut broker_for_proof,
            &mut vault,
            &sref,
            &proof,
            RouteKind::ToolBackend,
            earlier,
        );
        assert!(
            denied_with(&replay, 401, VaultDenyReason::ExpiredProof),
            "{replay:?}"
        );
        assert_eq!(vault.fetch_count, fetches);
    }
    // A clock that only ever moves forwards is unaffected.
    let h = handle("forward", expiry);
    assert!(released(&release(
        &mut broker,
        &mut vault,
        &sref,
        &h,
        RouteKind::ToolBackend,
        T0
    )));
}

#[test]
fn a_handle_flagged_as_already_consumed_is_refused_before_the_vault() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    // The verifier states that the handle was already redeemed; the sealed
    // proof carries that statement and nobody can clear it afterwards.
    let flagged = sealed(ProofClaims::CallHandle(CallHandleClaims {
        handle_id: "flagged".to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: "tenant-a".to_owned(),
        target_backend: backend(),
        expires_at: T0.plus(Duration::from_secs(30)),
        revoked: false,
        already_consumed: true,
        approval_digest: None,
    }));
    let ReleaseProof::CallHandle(inner) = flagged.as_proof() else {
        panic!("a call handle was sealed");
    };
    assert!(inner.already_consumed());
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &flagged,
        RouteKind::ToolBackend,
        T0,
    );
    assert!(
        denied_with(&out, 401, VaultDenyReason::ConsumedCallHandle),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, 0);
}

#[test]
fn the_same_handle_identifier_in_two_tenants_is_two_handles() {
    let (sref_a, sref_b) = (secret_ref_for(TENANT_A), secret_ref_for(TENANT_B));
    let mut vault = vault_with_secrets(&[&sref_a, &sref_b]);
    let mut broker = VaultBroker::default();
    let expires_at = T0.plus(Duration::from_secs(30));
    for (tenant, sref) in [(TENANT_A, &sref_a), (TENANT_B, &sref_b)] {
        let proof = handle_for(tenant, "shared-id", expires_at);
        let out = release(
            &mut broker,
            &mut vault,
            sref,
            &proof,
            RouteKind::ToolBackend,
            T0,
        );
        assert!(released(&out), "{tenant}: {out:?}");
    }
    for (tenant, sref) in [(TENANT_A, &sref_a), (TENANT_B, &sref_b)] {
        let proof = handle_for(tenant, "shared-id", expires_at);
        let out = release(
            &mut broker,
            &mut vault,
            sref,
            &proof,
            RouteKind::ToolBackend,
            T0,
        );
        assert!(
            denied_with(&out, 401, VaultDenyReason::ConsumedCallHandle),
            "{tenant}: {out:?}"
        );
    }
}

#[test]
fn a_handle_served_from_a_model_lease_is_still_consumed() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let expires_at = T0.plus(Duration::from_secs(30));
    let first = handle("lease-maker", expires_at);
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &first,
        RouteKind::ModelProvider,
        T0,
    );
    assert!(released(&out), "{out:?}");

    vault.forced_error = Some(VaultError::Unavailable);
    let during = handle("during-outage", expires_at);
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &during,
        RouteKind::ModelProvider,
        T0,
    );
    assert!(
        matches!(
            out,
            ReleaseOutcome::Released {
                served_from_model_lease: true,
                ..
            }
        ),
        "{out:?}"
    );
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &during,
        RouteKind::ModelProvider,
        T0,
    );
    assert!(
        denied_with(&out, 401, VaultDenyReason::ConsumedCallHandle),
        "{out:?}"
    );
}

#[test]
fn malformed_handle_identifiers_are_denied_before_the_vault_is_contacted() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let expires_at = T0.plus(Duration::from_secs(60));

    for bad in ["".to_owned(), "h".repeat(MAX_REF_LEN + 1)] {
        for route_kind in [RouteKind::ToolBackend, RouteKind::ModelProvider] {
            let proof = handle(&bad, expires_at);
            let out = release(&mut broker, &mut vault, &sref, &proof, route_kind, T0);
            assert!(
                matches!(
                    out,
                    ReleaseOutcome::Denied {
                        http_status: 403,
                        reason: Reason::PolicyError,
                        detail: VaultDenyReason::MalformedProof,
                    }
                ),
                "handle_id of len {} must be denied",
                bad.len()
            );
        }
    }
    assert_eq!(vault.fetch_count, 0);

    // The boundary length is still accepted.
    let ok = handle(&"h".repeat(MAX_REF_LEN), expires_at);
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &ok,
        RouteKind::ToolBackend,
        T0,
    );
    assert!(released(&out), "{out:?}");
}
