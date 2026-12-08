//! Regression tests for the bounded consumed-call-handle tracker (`CCA-015`,
//! `NTG-SWARM-002`, `TG-AUD-019`): a full tracker fails closed instead of
//! evicting a live entry, and malformed handle identifiers are refused.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{BackendName, Reason, Subject, UnixMillis};
use tatarus_vault::{
    CallHandleProof, CallerRole, CredentialKind, CredentialReleaseRequest, ExternalVaultKind,
    InMemoryExternalVault, MAX_REF_LEN, MAX_TRACKED_CALL_HANDLES, ReleaseOutcome, ReleaseProof,
    RouteKind, StoredVaultSecret, VaultBroker, VaultDenyReason, VaultError, VaultSecretRef,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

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

fn handle(id: &str, expires_at: UnixMillis) -> ReleaseProof {
    ReleaseProof::CallHandle(CallHandleProof {
        handle_id: id.to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: "tenant-a".to_owned(),
        target_backend: backend(),
        expires_at,
        revoked: false,
        already_consumed: false,
        approval_digest: None,
    })
}

fn release(
    broker: &mut VaultBroker,
    vault: &mut InMemoryExternalVault,
    sref: &VaultSecretRef,
    proof: &ReleaseProof,
    route_kind: RouteKind,
    now: UnixMillis,
) -> ReleaseOutcome {
    let target = backend();
    broker.release_for_egress(
        &CredentialReleaseRequest {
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

fn fill_tracker(
    broker: &mut VaultBroker,
    vault: &mut InMemoryExternalVault,
    sref: &VaultSecretRef,
    count: usize,
    expires_at: UnixMillis,
) {
    for i in 0..count {
        let proof = handle(&format!("filler-{i}"), expires_at);
        let out = release(broker, vault, sref, &proof, RouteKind::ToolBackend, T0);
        assert!(matches!(out, ReleaseOutcome::Released { .. }), "filler {i}");
    }
}

#[test]
fn full_tracker_fails_closed_and_never_evicts_a_live_consumed_handle() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let expires_at = T0.plus(Duration::from_secs(60));

    // H1 is redeemed first, so it is the earliest-expiring entry in the tracker.
    let h1 = handle("h1", expires_at);
    let first = release(
        &mut broker,
        &mut vault,
        &sref,
        &h1,
        RouteKind::ToolBackend,
        T0,
    );
    assert!(matches!(first, ReleaseOutcome::Released { .. }));
    fill_tracker(
        &mut broker,
        &mut vault,
        &sref,
        MAX_TRACKED_CALL_HANDLES - 1,
        expires_at,
    );

    // The tracker is full of live entries: a new handle must be refused with a
    // retryable 503 and must not reach the vault.
    let fetches = vault.fetch_count;
    for route_kind in [RouteKind::ToolBackend, RouteKind::ModelProvider] {
        let fresh = handle("fresh", expires_at);
        let outcome = release(&mut broker, &mut vault, &sref, &fresh, route_kind, T0);
        let ReleaseOutcome::Outage(o) = outcome else {
            panic!("expected fail-closed 503 for a full tracker, got {outcome:?}");
        };
        assert_eq!(o.http_status, 503);
        assert!(o.retry_after_secs >= 1);
        assert_eq!(o.reason, Reason::DependencyUnavailable);
        assert_eq!(o.detail, VaultError::CallHandleTrackerFull);
    }
    assert_eq!(vault.fetch_count, fetches);

    // H1 must still be refused as consumed (it was not evicted to make room).
    assert!(matches!(
        release(
            &mut broker,
            &mut vault,
            &sref,
            &h1,
            RouteKind::ToolBackend,
            T0
        ),
        ReleaseOutcome::Denied {
            http_status: 401,
            detail: VaultDenyReason::ConsumedCallHandle,
            ..
        }
    ));
    assert_eq!(vault.fetch_count, fetches);
}

#[test]
fn expired_entries_free_tracker_capacity() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    fill_tracker(
        &mut broker,
        &mut vault,
        &sref,
        MAX_TRACKED_CALL_HANDLES,
        T0.plus(Duration::from_secs(30)),
    );

    let later = T0.plus(Duration::from_secs(31));
    let fresh = handle("fresh", later.plus(Duration::from_secs(30)));
    assert!(matches!(
        release(
            &mut broker,
            &mut vault,
            &sref,
            &fresh,
            RouteKind::ToolBackend,
            later
        ),
        ReleaseOutcome::Released { .. }
    ));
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
            assert!(
                matches!(
                    release(&mut broker, &mut vault, &sref, &proof, route_kind, T0),
                    ReleaseOutcome::Denied {
                        http_status: 403,
                        reason: Reason::PolicyError,
                        detail: VaultDenyReason::MalformedProof,
                        ..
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
    assert!(matches!(
        release(
            &mut broker,
            &mut vault,
            &sref,
            &ok,
            RouteKind::ToolBackend,
            T0
        ),
        ReleaseOutcome::Released { .. }
    ));
}
