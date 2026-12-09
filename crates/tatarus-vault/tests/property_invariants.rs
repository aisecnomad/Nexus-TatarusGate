//! Property-based security invariants for `tatarus-vault`
//! (`ARCH-177`, `DEP-120`, `DEP-121`, `DEP-122`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{BackendName, Subject, UnixMillis};
use tatarus_vault::{
    CallerRole, CredentialKind, DelegationTokenProof, ExternalVaultKind, InMemoryExternalVault,
    ReleaseOutcome, ReleaseProof, RouteKind, StoredVaultSecret, VaultError, VaultSecretRef,
    VerifiedCredentialReleaseRequest,
};

mod common;
use common::ProofIssuer;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

proptest! {
    #[test]
    fn deadline_is_strictly_250_ms(latency_ms in 0u64..500) {
        let mut vault = InMemoryExternalVault::new();
        let sref = VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "t1", "sec/tok").unwrap();
        let target = BackendName::parse("svc-api").unwrap();
        vault.insert(
            sref.clone(),
            StoredVaultSecret {
                header_name: "authorization".to_owned(),
                header_prefix: "Bearer".to_owned(),
                secret: "tok_val_01".to_owned(),
                kind: CredentialKind::ShortLivedAccessToken,
                expires_at: T0.plus(Duration::from_secs(120)),
            },
        );
        vault.simulated_latency = Duration::from_millis(latency_ms);

        let mut issuer = ProofIssuer::new();
        let tok = issuer.issue(ReleaseProof::DelegationToken(DelegationTokenProof {
            token_id: "jti".to_owned(),
            subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
            tenant_id: "t1".to_owned(),
            audience: target.clone(),
            expires_at: T0.plus(Duration::from_secs(300)),
            approval_digest: None,
        }));

        let mut broker = issuer.broker();
        let outcome = broker.release_for_egress_verified(
            VerifiedCredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                presented_proof: Some(&tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        );

        if latency_ms <= 250 {
            let ok = matches!(outcome, ReleaseOutcome::Released { served_from_model_lease: false, .. });
            prop_assert!(ok);
        } else {
            let outage = matches!(outcome, ReleaseOutcome::Outage(ref o) if o.http_status == 503);
            prop_assert!(outage);
        }
    }

    #[test]
    fn model_lease_lasts_at_most_60_seconds_and_tool_routes_never_use_lease(
        elapsed_ms in 0u64..120_000,
        is_model_route in any::<bool>(),
    ) {
        let route_kind = if is_model_route {
            RouteKind::ModelProvider
        } else {
            RouteKind::ToolBackend
        };
        let mut vault = InMemoryExternalVault::new();
        let sref = VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "t1", "sec/key").unwrap();
        let target = BackendName::parse("provider-api").unwrap();
        vault.insert(
            sref.clone(),
            StoredVaultSecret {
                header_name: "authorization".to_owned(),
                header_prefix: "Bearer".to_owned(),
                secret: "key_val_01".to_owned(),
                kind: CredentialKind::ShortLivedApiKey,
                expires_at: T0.plus(Duration::from_secs(300)),
            },
        );
        let mut issuer = ProofIssuer::new();
        let tok = issuer.issue(ReleaseProof::DelegationToken(DelegationTokenProof {
            token_id: "jti".to_owned(),
            subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
            tenant_id: "t1".to_owned(),
            audience: target.clone(),
            expires_at: T0.plus(Duration::from_secs(600)),
            approval_digest: None,
        }));

        let mut broker = issuer.broker();
        // The route is a registered model route; what varies is the kind the
        // request declares, and a request that declares a tool backend never
        // uses the lease (`EM-05`).
        broker.register_model_route(target.clone(), &sref);
        // Warm lease at T0.
        let warm = broker.release_for_egress_verified(
            VerifiedCredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                presented_proof: Some(&tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        );
        // The warm-up is a live release on either kind of route.
        prop_assert!(
            matches!(
                warm,
                ReleaseOutcome::Released {
                    served_from_model_lease: false,
                    ..
                }
            ),
            "{warm:?}"
        );

        // Vault goes down.
        vault.forced_error = Some(VaultError::Unavailable);
        let outcome = broker.release_for_egress_verified(
            VerifiedCredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                presented_proof: Some(&tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0.plus(Duration::from_millis(elapsed_ms)),
        );

        if is_model_route && elapsed_ms <= 60_000 {
            let leased = matches!(outcome, ReleaseOutcome::Released { served_from_model_lease: true, .. });
            prop_assert!(leased);
        } else {
            let outage = matches!(outcome, ReleaseOutcome::Outage(ref o) if o.http_status == 503);
            prop_assert!(outage);
        }
    }

    #[test]
    fn secret_ref_rejects_traversal_and_unsafe_paths(path in "[\\x00-\\x7F]{0,40}") {
        let res = VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "tenant-a", &path);
        let has_bad_segment = path.split('/').any(|s| s.is_empty() || s == "." || s == "..");
        let valid_chars = path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'));
        let expected_ok = !path.is_empty()
            && !path.starts_with('/')
            && !path.ends_with('/')
            && !path.contains("//")
            && !path.contains('\\')
            && !has_bad_segment
            && valid_chars;
        prop_assert_eq!(res.is_ok(), expected_ok);
    }
}
