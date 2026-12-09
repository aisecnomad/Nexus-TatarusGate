//! A credential release is reachable only through verification (`EM-05`,
//! `F101-3`, `TG-AUD-019`, `ARCH-176`).
//!
//! The types make the rest of this file's premise true: the broker takes only
//! a `VerifiedReleaseProof`, and only `VerifiedReleaseProof::verify` makes one
//! (the `compile_fail` examples on those types). These tests go through that
//! public path and show that every answer of the verifier port that should
//! stop a release does stop it, before the external vault is contacted, and
//! that a port which answers nothing releases nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{BackendName, Reason, Sha256Digest, Subject, UnixMillis};
use tatarus_vault::{
    CallHandleProof, CallerRole, CredentialKind, DelegationTokenProof, ExternalVaultKind,
    InMemoryExternalVault, ReleaseOutcome, ReleaseProof, ReleaseProofVerifier, RouteKind,
    StoredVaultSecret, VaultBroker, VaultDenyReason, VaultSecretRef,
    VerifiedCredentialReleaseRequest, VerifiedReleaseProof, compute_call_approval_digest,
};

mod common;
use common::ProofIssuer;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const TENANT: &str = "tenant-a";

fn backend(name: &str) -> BackendName {
    BackendName::parse(name).unwrap()
}

fn stripe() -> BackendName {
    backend("stripe-api")
}

fn secret_ref_for(tenant: &str) -> VaultSecretRef {
    VaultSecretRef::new(
        ExternalVaultKind::HashiCorpVault,
        tenant,
        "prod/stripe/api-key",
    )
    .unwrap()
}

fn secret_ref() -> VaultSecretRef {
    secret_ref_for(TENANT)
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

fn in_a_minute() -> UnixMillis {
    T0.plus(Duration::from_secs(60))
}

fn token_claims(id: &str, tenant: &str, audience: &BackendName) -> DelegationTokenProof {
    DelegationTokenProof {
        token_id: id.to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: tenant.to_owned(),
        audience: audience.clone(),
        expires_at: in_a_minute(),
        approval_digest: None,
    }
}

fn handle_claims(id: &str, tenant: &str, target: &BackendName) -> CallHandleProof {
    CallHandleProof {
        handle_id: id.to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: tenant.to_owned(),
        target_backend: target.clone(),
        expires_at: in_a_minute(),
        approval_digest: None,
    }
}

/// A delegation token and a call handle for the same call, as presented text.
fn one_of_each(issuer: &mut ProofIssuer, name: &str) -> [String; 2] {
    [
        issuer.issue(ReleaseProof::DelegationToken(token_claims(
            &format!("jti-{name}"),
            TENANT,
            &stripe(),
        ))),
        issuer.issue(ReleaseProof::CallHandle(handle_claims(
            &format!("ch-{name}"),
            TENANT,
            &stripe(),
        ))),
    ]
}

/// A tool call toward `target` that needs the credential under `sref`, with
/// whatever `verifier` sealed for the presented proof.
fn request<'a>(
    target: &'a BackendName,
    sref: &'a VaultSecretRef,
    proof: Option<VerifiedReleaseProof>,
) -> VerifiedCredentialReleaseRequest<'a> {
    VerifiedCredentialReleaseRequest {
        caller_role: CallerRole::EgressGateway,
        route_kind: RouteKind::ToolBackend,
        target_backend: target,
        requires_brokered_credential: true,
        secret_ref: Some(sref),
        proof,
        required_approval_digest: None,
        action_digest: None,
    }
}

/// Presents `presented` as a gateway would: the crate asks `verifier` at
/// `now`, and the broker decides at the same `now`.
fn release(
    broker: &mut VaultBroker,
    vault: &mut InMemoryExternalVault,
    verifier: &dyn ReleaseProofVerifier,
    sref: &VaultSecretRef,
    presented: &str,
    now: UnixMillis,
) -> ReleaseOutcome {
    let target = stripe();
    let proof = VerifiedReleaseProof::verify(verifier, presented, now);
    broker.release_for_egress_verified(request(&target, sref, proof), vault, now)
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

#[test]
fn a_proof_the_verifier_does_not_authenticate_releases_nothing() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let mut issuer = ProofIssuer::new();
    let [token, _] = one_of_each(&mut issuer, "real");

    // Text nobody issued, the issued text altered by one character, and text
    // another issuer handed out for the very same claims.
    let mut elsewhere = ProofIssuer::new();
    let _ = one_of_each(&mut elsewhere, "padding");
    let foreign = elsewhere.issue(ReleaseProof::DelegationToken(token_claims(
        "jti-real",
        TENANT,
        &stripe(),
    )));
    assert_ne!(foreign, token);
    for presented in ["", "made-up", &format!("{token}x"), &foreign] {
        assert!(
            VerifiedReleaseProof::verify(&issuer, presented, T0).is_none(),
            "{presented:?} must not be sealed"
        );
        let out = release(&mut broker, &mut vault, &issuer, &sref, presented, T0);
        assert!(
            matches!(
                out,
                ReleaseOutcome::Denied {
                    http_status: 401,
                    reason: Reason::InvalidToken,
                    detail: VaultDenyReason::MissingProof,
                }
            ),
            "{presented:?}: {out:?}"
        );
    }
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");

    // The text the issuer did hand out releases.
    let out = release(&mut broker, &mut vault, &issuer, &sref, &token, T0);
    assert!(released(&out), "{out:?}");
}

#[test]
fn a_revoked_proof_is_refused_and_a_revocation_reaches_the_next_release() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let mut issuer = ProofIssuer::new();

    // Revoked before it is ever presented.
    for presented in one_of_each(&mut issuer, "revoked") {
        issuer.revoke(&presented);
        let out = release(&mut broker, &mut vault, &issuer, &sref, &presented, T0);
        assert!(
            matches!(
                out,
                ReleaseOutcome::Denied {
                    http_status: 401,
                    reason: Reason::Revoked,
                    detail: VaultDenyReason::RevokedProof,
                }
            ),
            "{out:?}"
        );
    }
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");

    // A reusable token releases, is revoked, and is refused from then on: a
    // release never rides on an earlier verification.
    let [token, _] = one_of_each(&mut issuer, "later");
    let out = release(&mut broker, &mut vault, &issuer, &sref, &token, T0);
    assert!(released(&out), "{out:?}");
    issuer.revoke(&token);
    let fetches = vault.fetch_count;
    let out = release(&mut broker, &mut vault, &issuer, &sref, &token, T0);
    assert!(
        denied_with(&out, 401, VaultDenyReason::RevokedProof),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, fetches);
}

#[test]
fn a_consumed_proof_is_refused() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let mut issuer = ProofIssuer::new();

    // The dispatch record says the handle was redeemed, at another replica.
    let [_, elsewhere] = one_of_each(&mut issuer, "elsewhere");
    issuer.record_redemption(&elsewhere);
    let out = release(&mut broker, &mut vault, &issuer, &sref, &elsewhere, T0);
    assert!(
        denied_with(&out, 401, VaultDenyReason::ConsumedCallHandle),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");

    // The broker redeemed the handle itself, and the dispatch record does not
    // say so yet.
    let [_, here] = one_of_each(&mut issuer, "here");
    let out = release(&mut broker, &mut vault, &issuer, &sref, &here, T0);
    assert!(released(&out), "{out:?}");
    assert_eq!(vault.fetch_count, 1);
    let out = release(&mut broker, &mut vault, &issuer, &sref, &here, T0);
    assert!(
        denied_with(&out, 401, VaultDenyReason::ConsumedCallHandle),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, 1);

    // A token that carries an approval stands for one call as well.
    let approved = issuer.issue(ReleaseProof::DelegationToken(DelegationTokenProof {
        approval_digest: Some(Sha256Digest::from_bytes([0x5A; 32])),
        ..token_claims("jti-approved", TENANT, &stripe())
    }));
    let out = release(&mut broker, &mut vault, &issuer, &sref, &approved, T0);
    assert!(released(&out), "{out:?}");
    assert_eq!(vault.fetch_count, 2);
    let out = release(&mut broker, &mut vault, &issuer, &sref, &approved, T0);
    assert!(
        denied_with(&out, 401, VaultDenyReason::ConsumedDelegationToken),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, 2);
}

#[test]
fn an_expired_proof_is_refused_even_if_it_was_sealed_while_it_was_live() {
    let sref = secret_ref();
    let target = stripe();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let mut issuer = ProofIssuer::new();
    let expiry = in_a_minute();

    for (name, now) in [
        ("at-expiry", expiry),
        ("after-expiry", expiry.plus(Duration::from_secs(1))),
    ] {
        for presented in one_of_each(&mut issuer, name) {
            let out = release(&mut broker, &mut vault, &issuer, &sref, &presented, now);
            assert!(
                denied_with(&out, 401, VaultDenyReason::ExpiredProof),
                "{name}: {out:?}"
            );
        }
    }

    // Sealed one millisecond before it expires, presented to the broker at
    // its expiry: the broker reads the expiry itself at release.
    for presented in one_of_each(&mut issuer, "held") {
        let sealed = issuer.verify(&presented, expiry.minus(Duration::from_millis(1)));
        assert!(sealed.is_some());
        let out =
            broker.release_for_egress_verified(request(&target, &sref, sealed), &mut vault, expiry);
        assert!(
            denied_with(&out, 401, VaultDenyReason::ExpiredProof),
            "{out:?}"
        );
    }
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");
}

#[test]
fn a_proof_for_another_origin_is_refused() {
    let sref = secret_ref();
    let (stripe, weather) = (stripe(), backend("weather-api"));
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();

    // The proof names another backend than the call's target.
    let mut broker = VaultBroker::default();
    for claims in [
        ReleaseProof::DelegationToken(token_claims("jti-weather", TENANT, &weather)),
        ReleaseProof::CallHandle(handle_claims("ch-weather", TENANT, &weather)),
    ] {
        let presented = issuer.issue(claims);
        let out = release(&mut broker, &mut vault, &issuer, &sref, &presented, T0);
        assert!(
            denied_with(&out, 403, VaultDenyReason::AudienceMismatch),
            "{out:?}"
        );
    }

    // The proof and the target agree on a backend the secret is not pinned
    // to, in the broker or on the reference itself.
    broker.bind_secret_to_backend(&sref, stripe.clone());
    let pinned_ref = sref.clone().with_bound_backend(stripe);
    for (bound_broker, bound_ref) in [
        (&mut broker, &sref),
        (&mut VaultBroker::default(), &pinned_ref),
    ] {
        for claims in [
            ReleaseProof::DelegationToken(token_claims("jti-weather", TENANT, &weather)),
            ReleaseProof::CallHandle(handle_claims("ch-weather-2", TENANT, &weather)),
        ] {
            let presented = issuer.issue(claims);
            let out = bound_broker.release_for_egress_verified(
                request(&weather, bound_ref, issuer.verify(&presented, T0)),
                &mut vault,
                T0,
            );
            assert!(
                denied_with(&out, 403, VaultDenyReason::SecretBackendMismatch),
                "{out:?}"
            );
        }
    }
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");
}

#[test]
fn a_proof_of_another_tenant_is_refused() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let mut issuer = ProofIssuer::new();
    for claims in [
        ReleaseProof::DelegationToken(token_claims("jti-b", "tenant-b", &stripe())),
        ReleaseProof::CallHandle(handle_claims("ch-b", "tenant-b", &stripe())),
    ] {
        let presented = issuer.issue(claims);
        let out = release(&mut broker, &mut vault, &issuer, &sref, &presented, T0);
        assert!(
            denied_with(&out, 403, VaultDenyReason::TenantMismatch),
            "{out:?}"
        );
    }
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");
}

#[test]
fn a_proof_with_the_wrong_approval_digest_is_refused() {
    let sref = secret_ref();
    let target = stripe();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default().with_approval_hasher(common::deterministic_digest);
    broker.require_approval_for_route(target.clone(), &sref);
    let mut issuer = ProofIssuer::new();
    let (approved_action, other_action) = (
        Sha256Digest::from_bytes([0xA1; 32]),
        Sha256Digest::from_bytes([0xB2; 32]),
    );
    let digest_for = |action: &Sha256Digest| {
        compute_call_approval_digest(TENANT, &target, &sref, action, common::deterministic_digest)
    };
    let mut release_for_approved_action = |issuer: &ProofIssuer, presented: &str| {
        broker.release_for_egress_verified(
            VerifiedCredentialReleaseRequest {
                action_digest: Some(approved_action),
                ..request(&target, &sref, issuer.verify(presented, T0))
            },
            &mut vault,
            T0,
        )
    };

    // No digest, a digest nobody could have signed, and the digest of an
    // approval for another action, on a token and on a call handle.
    for (name, carried) in [
        ("none", None),
        ("made-up", Some(Sha256Digest::from_bytes([0xEE; 32]))),
        ("other-action", Some(digest_for(&other_action))),
    ] {
        for claims in [
            ReleaseProof::DelegationToken(DelegationTokenProof {
                approval_digest: carried,
                ..token_claims(&format!("jti-{name}"), TENANT, &target)
            }),
            ReleaseProof::CallHandle(CallHandleProof {
                approval_digest: carried,
                ..handle_claims(&format!("ch-{name}"), TENANT, &target)
            }),
        ] {
            let presented = issuer.issue(claims);
            let out = release_for_approved_action(&issuer, &presented);
            assert!(
                denied_with(
                    &out,
                    403,
                    VaultDenyReason::MissingOrMismatchedApprovalDigest
                ),
                "{name}: {out:?}"
            );
        }
    }

    // The digest of the approval for this action releases.
    let presented = issuer.issue(ReleaseProof::DelegationToken(DelegationTokenProof {
        approval_digest: Some(digest_for(&approved_action)),
        ..token_claims("jti-approved", TENANT, &target)
    }));
    let out = release_for_approved_action(&issuer, &presented);
    assert!(released(&out), "{out:?}");
    assert_eq!(vault.fetch_count, 1, "only the release reached the vault");
}

/// Authenticates every text it is given as `claims`, and leaves both status
/// questions of the port at their defaults.
struct AuthenticatesOnly {
    claims: ReleaseProof,
}

impl ReleaseProofVerifier for AuthenticatesOnly {
    fn verify_proof(&self, _raw_proof: &str, _now: UnixMillis) -> Option<ReleaseProof> {
        Some(self.claims.clone())
    }
}

/// As [`AuthenticatesOnly`], with a revocation list that holds nothing and no
/// dispatch record.
struct NoDispatchRecord {
    claims: ReleaseProof,
}

impl ReleaseProofVerifier for NoDispatchRecord {
    fn verify_proof(&self, _raw_proof: &str, _now: UnixMillis) -> Option<ReleaseProof> {
        Some(self.claims.clone())
    }

    fn is_revoked(&self, _proof: &ReleaseProof, _now: UnixMillis) -> bool {
        false
    }
}

#[test]
fn a_verifier_that_answers_no_status_question_releases_nothing() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let token = ReleaseProof::DelegationToken(token_claims("jti", TENANT, &stripe()));
    let handle = ReleaseProof::CallHandle(handle_claims("ch", TENANT, &stripe()));

    // Claims that are right in every field, from a verifier that says nothing
    // about revocation: refused as revoked.
    for claims in [&token, &handle] {
        let verifier = AuthenticatesOnly {
            claims: claims.clone(),
        };
        let out = release(&mut broker, &mut vault, &verifier, &sref, "presented", T0);
        assert!(
            denied_with(&out, 401, VaultDenyReason::RevokedProof),
            "{out:?}"
        );
    }

    // With a revocation list and no dispatch record, a call handle is still
    // refused, as already redeemed.
    let verifier = NoDispatchRecord { claims: handle };
    let out = release(&mut broker, &mut vault, &verifier, &sref, "presented", T0);
    assert!(
        denied_with(&out, 401, VaultDenyReason::ConsumedCallHandle),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");

    // A delegation token is not asked about redemption, so the same verifier
    // releases against one.
    let verifier = NoDispatchRecord { claims: token };
    let out = release(&mut broker, &mut vault, &verifier, &sref, "presented", T0);
    assert!(released(&out), "{out:?}");
}

#[test]
fn every_release_asks_the_verifier_again() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let mut issuer = ProofIssuer::new();
    let [token, _] = one_of_each(&mut issuer, "reusable");
    for releases in 1..=3 {
        let out = release(&mut broker, &mut vault, &issuer, &sref, &token, T0);
        assert!(released(&out), "{out:?}");
        assert_eq!(issuer.times_asked(), releases);
        assert_eq!(vault.fetch_count, releases);
    }
}

#[test]
fn a_sealed_proof_does_not_lift_any_other_refusal() {
    let sref = secret_ref();
    let target = stripe();
    let mut vault = vault_with_secret(&sref);
    let mut broker = VaultBroker::default();
    let mut issuer = ProofIssuer::new();
    let [token, _] = one_of_each(&mut issuer, "good");

    // An agent that asks for the credential itself.
    let out = broker.release_for_egress_verified(
        VerifiedCredentialReleaseRequest {
            caller_role: CallerRole::AgentWorkload,
            ..request(&target, &sref, issuer.verify(&token, T0))
        },
        &mut vault,
        T0,
    );
    assert!(
        denied_with(&out, 403, VaultDenyReason::DirectAgentReadForbidden),
        "{out:?}"
    );

    // A credentialed route that names no secret.
    let out = broker.release_for_egress_verified(
        VerifiedCredentialReleaseRequest {
            secret_ref: None,
            ..request(&target, &sref, issuer.verify(&token, T0))
        },
        &mut vault,
        T0,
    );
    assert!(
        denied_with(&out, 403, VaultDenyReason::MissingSecretRef),
        "{out:?}"
    );

    // No proof at all.
    let out = broker.release_for_egress_verified(request(&target, &sref, None), &mut vault, T0);
    assert!(
        denied_with(&out, 401, VaultDenyReason::MissingProof),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");
}
