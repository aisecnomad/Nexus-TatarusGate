//! A credential release is reachable only through the broker's own verifier
//! (`EM-05`, `F101-3`, `TG-AUD-019`, `ARCH-176`).
//!
//! A request carries presented text and nothing else about the proof (the
//! `compile_fail` examples in the crate). These tests present text to a broker
//! and show that the broker itself asks the verifier it was built with, on
//! every release and at that release's `now`; that every answer which should
//! stop a release does stop it, before the external vault is contacted; and
//! that a verifier which answers nothing releases nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{BackendName, Reason, Sha256Digest, Subject, UnixMillis};
use tatarus_vault::{
    CallHandleProof, CallerRole, CredentialKind, DEFAULT_MAX_CREDENTIAL_TTL, DelegationTokenProof,
    ExternalVaultKind, InMemoryExternalVault, ReleaseOutcome, ReleaseProof, ReleaseProofVerifier,
    RouteKind, StoredVaultSecret, VaultBroker, VaultDenyReason, VaultSecretRef,
    VerifiedCredentialReleaseRequest, compute_call_approval_digest,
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

/// A tool call toward `target` that needs the credential under `sref` and
/// presents `presented`.
fn request<'a>(
    target: &'a BackendName,
    sref: &'a VaultSecretRef,
    presented: Option<&'a str>,
) -> VerifiedCredentialReleaseRequest<'a> {
    VerifiedCredentialReleaseRequest {
        caller_role: CallerRole::EgressGateway,
        route_kind: RouteKind::ToolBackend,
        target_backend: target,
        requires_brokered_credential: true,
        secret_ref: Some(sref),
        presented_proof: presented,
        required_approval_digest: None,
        action_digest: None,
    }
}

/// Presents `presented` to `broker` at `now`, toward Stripe.
fn release(
    broker: &mut VaultBroker,
    vault: &mut InMemoryExternalVault,
    sref: &VaultSecretRef,
    presented: &str,
    now: UnixMillis,
) -> ReleaseOutcome {
    let target = stripe();
    broker.release_for_egress_verified(request(&target, sref, Some(presented)), vault, now)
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
    let target = stripe();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    let [token, _] = one_of_each(&mut issuer, "real");

    // Text nobody issued, the issued text altered by one character, and text
    // another issuer handed out for the very same claims: the broker asks the
    // verifier it was built with, and no other.
    let mut elsewhere = ProofIssuer::new();
    let [_, _] = one_of_each(&mut elsewhere, "padding");
    let foreign = elsewhere.issue(ReleaseProof::DelegationToken(token_claims(
        "jti-real",
        TENANT,
        &stripe(),
    )));
    assert_ne!(foreign, token);
    for presented in ["", "made-up", &format!("{token}x"), &foreign] {
        let out = release(&mut broker, &mut vault, &sref, presented, T0);
        assert!(
            matches!(
                out,
                ReleaseOutcome::Denied {
                    http_status: 401,
                    reason: Reason::InvalidToken,
                    detail: VaultDenyReason::UnauthenticatedProof,
                }
            ),
            "{presented:?}: {out:?}"
        );
    }
    assert_eq!(elsewhere.times_asked(), 0);

    // What the presenter can see is what it sees when nothing is presented:
    // only the internal detail tells the two apart.
    let out = broker.release_for_egress_verified(request(&target, &sref, None), &mut vault, T0);
    assert!(
        matches!(
            out,
            ReleaseOutcome::Denied {
                http_status: 401,
                reason: Reason::InvalidToken,
                detail: VaultDenyReason::MissingProof,
            }
        ),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");

    // The text the issuer did hand out releases.
    let out = release(&mut broker, &mut vault, &sref, &token, T0);
    assert!(released(&out), "{out:?}");
}

#[test]
fn a_revoked_proof_is_refused_and_a_revocation_reaches_the_next_release() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();

    // Revoked before it is ever presented.
    for presented in one_of_each(&mut issuer, "revoked") {
        issuer.revoke(&presented);
        let out = release(&mut broker, &mut vault, &sref, &presented, T0);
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
    let out = release(&mut broker, &mut vault, &sref, &token, T0);
    assert!(released(&out), "{out:?}");
    issuer.revoke(&token);
    let fetches = vault.fetch_count;
    let out = release(&mut broker, &mut vault, &sref, &token, T0);
    assert!(
        denied_with(&out, 401, VaultDenyReason::RevokedProof),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, fetches);
}

#[test]
fn a_token_revoked_after_earlier_releases_is_refused_at_the_time_of_the_next_one() {
    // The reviewed defect: three proofs sealed at T0 for one token still
    // released at T0+50s, after the token was revoked. Nothing is sealed any
    // more; the broker asks at each release's own `now`.
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    let [token, _] = one_of_each(&mut issuer, "stockpiled");
    let revoked_from = T0.plus(Duration::from_secs(40));
    issuer.revoke_from(&token, revoked_from);

    for now in [
        T0,
        T0.plus(Duration::from_secs(20)),
        revoked_from.minus(Duration::from_millis(1)),
    ] {
        let out = release(&mut broker, &mut vault, &sref, &token, now);
        assert!(released(&out), "{now:?}: {out:?}");
    }
    assert_eq!(vault.fetch_count, 3);
    for now in [revoked_from, T0.plus(Duration::from_secs(50))] {
        let out = release(&mut broker, &mut vault, &sref, &token, now);
        assert!(
            denied_with(&out, 401, VaultDenyReason::RevokedProof),
            "{now:?}: {out:?}"
        );
    }
    assert_eq!(vault.fetch_count, 3, "a refusal must not reach the vault");
}

#[test]
fn a_consumed_proof_is_refused() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();

    // The dispatch record says the handle was redeemed, at another replica.
    let [_, elsewhere] = one_of_each(&mut issuer, "elsewhere");
    issuer.record_redemption(&elsewhere);
    let out = release(&mut broker, &mut vault, &sref, &elsewhere, T0);
    assert!(
        denied_with(&out, 401, VaultDenyReason::ConsumedCallHandle),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");

    // The broker redeemed the handle itself, and the dispatch record does not
    // say so yet.
    let [_, here] = one_of_each(&mut issuer, "here");
    let out = release(&mut broker, &mut vault, &sref, &here, T0);
    assert!(released(&out), "{out:?}");
    assert_eq!(vault.fetch_count, 1);
    let out = release(&mut broker, &mut vault, &sref, &here, T0);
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
    let out = release(&mut broker, &mut vault, &sref, &approved, T0);
    assert!(released(&out), "{out:?}");
    assert_eq!(vault.fetch_count, 2);
    let out = release(&mut broker, &mut vault, &sref, &approved, T0);
    assert!(
        denied_with(&out, 401, VaultDenyReason::ConsumedDelegationToken),
        "{out:?}"
    );
    assert_eq!(vault.fetch_count, 2);
}

#[test]
fn a_single_use_proof_redeemed_elsewhere_is_refused_at_the_time_of_the_release() {
    // The reviewed defect: a call handle sealed at T0 and redeemed elsewhere
    // released at T0+30s. And the dispatch record is asked for every proof
    // that stands for one call, an approval-carrying token included.
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    let redeemed_from = T0.plus(Duration::from_secs(20));

    let [_, handle] = one_of_each(&mut issuer, "elsewhere");
    let approved = issuer.issue(ReleaseProof::DelegationToken(DelegationTokenProof {
        approval_digest: Some(Sha256Digest::from_bytes([0x5A; 32])),
        ..token_claims("jti-approved-elsewhere", TENANT, &stripe())
    }));
    for (presented, why) in [
        (&handle, VaultDenyReason::ConsumedCallHandle),
        (&approved, VaultDenyReason::ConsumedDelegationToken),
    ] {
        issuer.record_redemption_from(presented, redeemed_from);
        let out = release(
            &mut broker,
            &mut vault,
            &sref,
            presented,
            T0.plus(Duration::from_secs(30)),
        );
        assert!(denied_with(&out, 401, why), "{out:?}");
    }
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");
    assert_eq!(issuer.times_asked_consumed(), 2);

    // A reusable token is not asked about, and releases.
    let [token, _] = one_of_each(&mut issuer, "reusable");
    let out = release(&mut broker, &mut vault, &sref, &token, T0);
    assert!(released(&out), "{out:?}");
    assert_eq!(issuer.times_asked_consumed(), 2);
}

#[test]
fn an_expired_proof_is_refused() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    let expiry = in_a_minute();

    for (name, now) in [
        ("at-expiry", expiry),
        ("after-expiry", expiry.plus(Duration::from_secs(1))),
    ] {
        for presented in one_of_each(&mut issuer, name) {
            let out = release(&mut broker, &mut vault, &sref, &presented, now);
            assert!(
                denied_with(&out, 401, VaultDenyReason::ExpiredProof),
                "{name}: {out:?}"
            );
        }
    }
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");

    // One millisecond earlier it releases: the expiry is read at the release.
    let [token, _] = one_of_each(&mut issuer, "live");
    let out = release(
        &mut broker,
        &mut vault,
        &sref,
        &token,
        expiry.minus(Duration::from_millis(1)),
    );
    assert!(released(&out), "{out:?}");
}

#[test]
fn a_proof_for_another_origin_is_refused() {
    let sref = secret_ref();
    let (stripe, weather) = (stripe(), backend("weather-api"));
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();

    // The proof names another backend than the call's target.
    let mut broker = issuer.broker();
    for claims in [
        ReleaseProof::DelegationToken(token_claims("jti-weather", TENANT, &weather)),
        ReleaseProof::CallHandle(handle_claims("ch-weather", TENANT, &weather)),
    ] {
        let presented = issuer.issue(claims);
        let out = release(&mut broker, &mut vault, &sref, &presented, T0);
        assert!(
            denied_with(&out, 403, VaultDenyReason::AudienceMismatch),
            "{out:?}"
        );
    }

    // The proof and the target agree on a backend the secret is not pinned
    // to, in the broker or on the reference itself.
    broker.bind_secret_to_backend(&sref, stripe.clone());
    let pinned_ref = sref.clone().with_bound_backend(stripe);
    for (bound_broker, bound_ref) in [(&mut broker, &sref), (&mut issuer.broker(), &pinned_ref)] {
        for claims in [
            ReleaseProof::DelegationToken(token_claims("jti-weather", TENANT, &weather)),
            ReleaseProof::CallHandle(handle_claims("ch-weather-2", TENANT, &weather)),
        ] {
            let presented = issuer.issue(claims);
            let out = bound_broker.release_for_egress_verified(
                request(&weather, bound_ref, Some(&presented)),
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
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    for claims in [
        ReleaseProof::DelegationToken(token_claims("jti-b", "tenant-b", &stripe())),
        ReleaseProof::CallHandle(handle_claims("ch-b", "tenant-b", &stripe())),
    ] {
        let presented = issuer.issue(claims);
        let out = release(&mut broker, &mut vault, &sref, &presented, T0);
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
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer
        .broker()
        .with_approval_hasher(common::deterministic_digest);
    broker.require_approval_for_route(target.clone(), &sref);
    let (approved_action, other_action) = (
        Sha256Digest::from_bytes([0xA1; 32]),
        Sha256Digest::from_bytes([0xB2; 32]),
    );
    let digest_for = |action: &Sha256Digest| {
        compute_call_approval_digest(TENANT, &target, &sref, action, common::deterministic_digest)
    };
    let mut release_for_approved_action = |presented: &str| {
        broker.release_for_egress_verified(
            VerifiedCredentialReleaseRequest {
                action_digest: Some(approved_action),
                ..request(&target, &sref, Some(presented))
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
            let out = release_for_approved_action(&presented);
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
    let out = release_for_approved_action(&presented);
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

fn broker_asking(verifier: impl ReleaseProofVerifier + Send + Sync + 'static) -> VaultBroker {
    VaultBroker::new(DEFAULT_MAX_CREDENTIAL_TTL, Box::new(verifier))
}

#[test]
fn a_verifier_that_answers_no_status_question_releases_nothing() {
    let sref = secret_ref();
    let mut vault = vault_with_secret(&sref);
    let token = ReleaseProof::DelegationToken(token_claims("jti", TENANT, &stripe()));
    let handle = ReleaseProof::CallHandle(handle_claims("ch", TENANT, &stripe()));
    let approved = ReleaseProof::DelegationToken(DelegationTokenProof {
        approval_digest: Some(Sha256Digest::from_bytes([0x5A; 32])),
        ..token_claims("jti-approved", TENANT, &stripe())
    });

    // Claims that are right in every field, from a verifier that says nothing
    // about revocation: refused as revoked.
    for claims in [&token, &handle, &approved] {
        let mut broker = broker_asking(AuthenticatesOnly {
            claims: claims.clone(),
        });
        let out = release(&mut broker, &mut vault, &sref, "presented", T0);
        assert!(
            denied_with(&out, 401, VaultDenyReason::RevokedProof),
            "{out:?}"
        );
    }

    // With a revocation list and no dispatch record, every proof that stands
    // for one call is still refused, as already redeemed.
    for (claims, why) in [
        (handle, VaultDenyReason::ConsumedCallHandle),
        (approved, VaultDenyReason::ConsumedDelegationToken),
    ] {
        let mut broker = broker_asking(NoDispatchRecord { claims });
        let out = release(&mut broker, &mut vault, &sref, "presented", T0);
        assert!(denied_with(&out, 401, why), "{out:?}");
    }
    assert_eq!(vault.fetch_count, 0, "a refusal must not reach the vault");

    // A reusable delegation token is not asked about redemption, so the same
    // verifier releases against one.
    let mut broker = broker_asking(NoDispatchRecord { claims: token });
    let out = release(&mut broker, &mut vault, &sref, "presented", T0);
    assert!(released(&out), "{out:?}");
}

#[test]
fn the_broker_itself_asks_its_verifier_on_every_release_at_that_release_s_now() {
    let sref = secret_ref();
    let target = stripe();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    let [token, _] = one_of_each(&mut issuer, "reusable");

    // This test never calls the verifier: every count below is the broker's.
    assert_eq!(issuer.times_asked(), 0);
    for (releases, seconds) in [(1, 0), (2, 7), (3, 31)] {
        let now = T0.plus(Duration::from_secs(seconds));
        let out = release(&mut broker, &mut vault, &sref, &token, now);
        assert!(released(&out), "{out:?}");
        assert_eq!(issuer.times_asked(), releases);
        assert_eq!(issuer.times_asked_revoked(), releases);
        assert_eq!(issuer.last_authenticated_at(), Some(now));
        assert_eq!(issuer.last_asked_at(), Some(now));
        assert_eq!(vault.fetch_count, releases);
    }
    assert_eq!(issuer.times_asked_consumed(), 0, "a reusable token");

    // A single-use proof: authenticity, revocation and redemption, all at the
    // release's `now`.
    let [_, handle] = one_of_each(&mut issuer, "single-use");
    let now = T0.plus(Duration::from_secs(45));
    let out = release(&mut broker, &mut vault, &sref, &handle, now);
    assert!(released(&out), "{out:?}");
    assert_eq!(
        (
            issuer.times_asked(),
            issuer.times_asked_revoked(),
            issuer.times_asked_consumed(),
            issuer.last_asked_at(),
        ),
        (4, 4, 1, Some(now))
    );

    // A refused release asks too, and a release that presents nothing has
    // nothing to ask about.
    let out = release(&mut broker, &mut vault, &sref, "made-up", now);
    assert!(
        denied_with(&out, 401, VaultDenyReason::UnauthenticatedProof),
        "{out:?}"
    );
    assert_eq!(issuer.times_asked(), 5);
    let out = broker.release_for_egress_verified(request(&target, &sref, None), &mut vault, now);
    assert!(
        denied_with(&out, 401, VaultDenyReason::MissingProof),
        "{out:?}"
    );
    assert_eq!(issuer.times_asked(), 5);
}

#[test]
fn an_authentic_proof_does_not_lift_any_other_refusal() {
    let sref = secret_ref();
    let target = stripe();
    let mut vault = vault_with_secret(&sref);
    let mut issuer = ProofIssuer::new();
    let mut broker = issuer.broker();
    let [token, _] = one_of_each(&mut issuer, "good");

    // An agent that asks for the credential itself.
    let out = broker.release_for_egress_verified(
        VerifiedCredentialReleaseRequest {
            caller_role: CallerRole::AgentWorkload,
            ..request(&target, &sref, Some(&token))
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
            ..request(&target, &sref, Some(&token))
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

#[test]
fn a_request_does_not_print_the_presented_proof() {
    let sref = secret_ref();
    let target = stripe();
    let shown = format!(
        "{:?}",
        request(&target, &sref, Some("bearer-text-of-the-proof"))
    );
    assert!(!shown.contains("bearer-text-of-the-proof"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}

/// Compiles only if `$type` does not implement `$trait`: with the
/// implementation, the two blanket impls below both apply and the `_` cannot
/// be inferred. Unlike the error code of a `compile_fail` example, which
/// stable rustdoc does not check, this is enforced by every build of the tests.
macro_rules! assert_not_impl {
    ($type:ty, $trait:path) => {{
        trait AmbiguousIfImpl<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
        struct Implemented;
        impl<T: ?Sized + $trait> AmbiguousIfImpl<Implemented> for T {}
        <$type as AmbiguousIfImpl<_>>::check();
    }};
}

#[test]
fn no_broker_exists_without_a_verifier_and_no_claims_come_from_nothing() {
    // A broker is only ever built with a verifier.
    assert_not_impl!(VaultBroker, Default);
    assert_not_impl!(VaultBroker, Clone);
    // Claims are written by a verifier, field by field.
    assert_not_impl!(ReleaseProof, Default);
    assert_not_impl!(DelegationTokenProof, Default);
    assert_not_impl!(CallHandleProof, Default);
    // What a request carries about the proof is text, and only text.
    let sref = secret_ref();
    let target = stripe();
    let presented: Option<&str> = request(&target, &sref, Some("text")).presented_proof;
    assert_eq!(presented, Some("text"));
}
