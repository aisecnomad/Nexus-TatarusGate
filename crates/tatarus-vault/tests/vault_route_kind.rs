//! The route kind is the registered one (`EM-05`, `DEP-121`, `DEP-122`,
//! `TG-AUD-057`): a request that declares a model provider gets the model
//! route's outage lease, and a credential that may outlive its proof, only on
//! a route the broker was told is a model route. What a request declares can
//! make a model route a tool route and never the reverse.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{BackendName, Reason, Subject, UnixMillis};
use tatarus_vault::{
    CallerRole, CredentialKind, DelegationTokenProof, ExternalVaultKind, InMemoryExternalVault,
    ReleaseOutcome, ReleaseProof, RouteKind, StoredVaultSecret, VaultBroker, VaultError,
    VaultSecretRef, VerifiedCredentialReleaseRequest,
};

mod common;
use common::ProofIssuer;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const TENANT: &str = "tenant-a";

fn provider() -> BackendName {
    BackendName::parse("openai-api").unwrap()
}

fn secret_ref(path: &str) -> VaultSecretRef {
    VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, TENANT, path).unwrap()
}

/// A vault whose credentials live five minutes: longer than any proof here.
fn vault_with_secrets(srefs: &[&VaultSecretRef]) -> InMemoryExternalVault {
    let mut vault = InMemoryExternalVault::new();
    for sref in srefs {
        vault.insert(
            (*sref).clone(),
            StoredVaultSecret {
                header_name: "authorization".to_owned(),
                header_prefix: "Bearer".to_owned(),
                secret: "provider-key".to_owned(),
                kind: CredentialKind::ShortLivedApiKey,
                expires_at: T0.plus(Duration::from_secs(300)),
            },
        );
    }
    vault
}

fn proof_expiry() -> UnixMillis {
    T0.plus(Duration::from_secs(60))
}

/// A reusable delegation token for the provider, as presented text.
fn token(issuer: &mut ProofIssuer) -> String {
    issuer.issue(ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: "jti".to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: TENANT.to_owned(),
        audience: provider(),
        expires_at: proof_expiry(),
        approval_digest: None,
    }))
}

fn release(
    broker: &mut VaultBroker,
    vault: &mut InMemoryExternalVault,
    sref: &VaultSecretRef,
    presented: &str,
    declared: RouteKind,
) -> ReleaseOutcome {
    let target = provider();
    broker.release_for_egress_verified(
        VerifiedCredentialReleaseRequest {
            caller_role: CallerRole::EgressGateway,
            route_kind: declared,
            target_backend: &target,
            requires_brokered_credential: true,
            secret_ref: Some(sref),
            presented_proof: Some(presented),
            required_approval_digest: None,
            action_digest: None,
        },
        vault,
        T0,
    )
}

/// The expiry of the credential a live release handed out.
fn live_expiry(outcome: ReleaseOutcome) -> UnixMillis {
    let ReleaseOutcome::Released {
        credential,
        served_from_model_lease: false,
    } = outcome
    else {
        panic!("expected a live release, got {outcome:?}");
    };
    credential.expires_at()
}

fn assert_fails_closed(outcome: &ReleaseOutcome) {
    let ReleaseOutcome::Outage(outage) = outcome else {
        panic!("expected a fail-closed 503, got {outcome:?}");
    };
    assert_eq!(outage.http_status, 503);
    assert!(outage.retry_after_secs >= 1);
    assert_eq!(outage.reason, Reason::DependencyUnavailable);
    assert_eq!(outage.detail, VaultError::Unavailable);
}

#[test]
fn a_request_cannot_declare_an_unregistered_route_to_be_a_model_route() {
    let sref = secret_ref("models/openai");
    let mut vault = vault_with_secrets(&[&sref]);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    let presented = token(&mut issuer);

    // The credential is clamped to the proof's expiry, as on a tool route
    // (`TG-AUD-057`), whatever the request declares.
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_eq!(live_expiry(out), proof_expiry());

    // And the vault's outage is a 503, as on a tool route (`DEP-121`): the
    // release above left no lease behind.
    vault.forced_error = Some(VaultError::Unavailable);
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_fails_closed(&out);
}

#[test]
fn a_registered_model_route_keeps_its_lease_and_a_request_can_only_tighten_it() {
    let sref = secret_ref("models/openai");
    let mut vault = vault_with_secrets(&[&sref]);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    broker.register_model_route(provider(), &sref);
    let presented = token(&mut issuer);

    // Declared as the model route it is registered as: the provider's
    // credential keeps its own expiry, and the route gets its lease.
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_eq!(live_expiry(out), T0.plus(Duration::from_secs(300)));

    // Declared as a tool backend: clamped, even though the route is registered.
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ToolBackend,
    );
    assert_eq!(live_expiry(out), proof_expiry());

    vault.forced_error = Some(VaultError::Unavailable);
    // Declared as a tool backend during the outage: 503, lease or no lease.
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ToolBackend,
    );
    assert_fails_closed(&out);
    // Declared as the model route: it continues on the lease (`DEP-122`).
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ModelProvider,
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
}

#[test]
fn a_model_route_is_registered_for_one_backend_and_one_secret() {
    let (registered, other) = (secret_ref("models/openai"), secret_ref("tools/jira"));
    let mut vault = vault_with_secrets(&[&registered, &other]);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    broker.register_model_route(provider(), &registered);
    let presented = token(&mut issuer);

    // Another secret reached through the registered backend is not a model
    // route: clamped, and no lease.
    let out = release(
        &mut broker,
        &mut vault,
        &other,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_eq!(live_expiry(out), proof_expiry());
    vault.forced_error = Some(VaultError::Unavailable);
    let out = release(
        &mut broker,
        &mut vault,
        &other,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_fails_closed(&out);
}

#[test]
fn a_lease_belongs_to_the_route_that_earned_it_not_to_the_secret() {
    let sref = secret_ref("models/shared");
    let other = BackendName::parse("azure-openai-api").unwrap();
    let mut vault = vault_with_secrets(&[&sref]);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    broker.register_model_route(provider(), &sref);
    broker.register_model_route(other.clone(), &sref);
    let presented = token(&mut issuer);
    let for_other = issuer.issue(ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: "jti-other".to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: TENANT.to_owned(),
        audience: other.clone(),
        expires_at: proof_expiry(),
        approval_digest: None,
    }));

    // Only the first route has a live release behind it.
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_eq!(live_expiry(out), T0.plus(Duration::from_secs(300)));

    // In the outage the second route, registered and never served, has no
    // lease of its own (`DEP-122`: one existing lease of that route).
    vault.forced_error = Some(VaultError::Unavailable);
    let out = broker.release_for_egress_verified(
        VerifiedCredentialReleaseRequest {
            caller_role: CallerRole::EgressGateway,
            route_kind: RouteKind::ModelProvider,
            target_backend: &other,
            requires_brokered_credential: true,
            secret_ref: Some(&sref),
            presented_proof: Some(&for_other),
            required_approval_digest: None,
            action_digest: None,
        },
        &mut vault,
        T0,
    );
    assert_fails_closed(&out);
}

#[test]
fn a_bad_secret_ends_the_lease_of_every_route_that_shares_it() {
    let sref = secret_ref("models/shared");
    let other = BackendName::parse("azure-openai-api").unwrap();
    let mut vault = vault_with_secrets(&[&sref]);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    broker.register_model_route(provider(), &sref);
    broker.register_model_route(other.clone(), &sref);
    let presented = token(&mut issuer);
    let for_other = issuer.issue(ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: "jti-other".to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: TENANT.to_owned(),
        audience: other.clone(),
        expires_at: proof_expiry(),
        approval_digest: None,
    }));
    let release_other = |broker: &mut VaultBroker, vault: &mut InMemoryExternalVault| {
        broker.release_for_egress_verified(
            VerifiedCredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ModelProvider,
                target_backend: &other,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                presented_proof: Some(&for_other),
                required_approval_digest: None,
                action_digest: None,
            },
            vault,
            T0,
        )
    };

    // Both routes earn a lease.
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_eq!(live_expiry(out), T0.plus(Duration::from_secs(300)));
    let out = release_other(&mut broker, &mut vault);
    assert_eq!(live_expiry(out), T0.plus(Duration::from_secs(300)));

    // The vault says, on the second route, that the secret is gone. Keying
    // the lease by route must not let the first route keep using it.
    vault.forced_error = Some(VaultError::SecretNotFound);
    let out = release_other(&mut broker, &mut vault);
    assert!(matches!(out, ReleaseOutcome::Outage(_)), "{out:?}");
    vault.forced_error = Some(VaultError::Unavailable);
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_fails_closed(&out);
}

#[test]
fn an_unregistered_model_route_is_a_tool_route_again_and_loses_its_lease() {
    let sref = secret_ref("models/openai");
    let mut vault = vault_with_secrets(&[&sref]);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    broker.register_model_route(provider(), &sref);
    let presented = token(&mut issuer);
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_eq!(live_expiry(out), T0.plus(Duration::from_secs(300)));

    // Withdrawn during an outage, then registered again: the lease earned
    // before the withdrawal is not brought back.
    vault.forced_error = Some(VaultError::Unavailable);
    broker.unregister_model_route(provider(), &sref);
    broker.register_model_route(provider(), &sref);
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_fails_closed(&out);

    // Withdrawn while the vault is up: clamped to the proof as a tool route.
    vault.forced_error = None;
    broker.unregister_model_route(provider(), &sref);
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &presented,
        RouteKind::ModelProvider,
    );
    assert_eq!(live_expiry(out), proof_expiry());
}
