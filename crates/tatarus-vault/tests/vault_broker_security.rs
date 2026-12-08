//! Security and conformance tests for `tatarus-vault`
//! (`PRIN-133`, `ARCH-071`, `ARCH-072`, `ARCH-176`, `ARCH-177`, `ARCH-179`,
//! `DEP-120..122`, `RMP-058`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{BackendName, Reason, Sha256Digest, Subject, UnixMillis};
use tatarus_vault::{
    CallHandleProof, CallerRole, CredentialError, CredentialKind, CredentialReleaseRequest,
    DelegationTokenProof, ExternalVaultKind, InMemoryExternalVault, MODEL_ROUTE_OUTAGE_LEASE,
    RawVaultReply, ReleaseOutcome, ReleaseProof, RouteKind, StoredVaultSecret, VaultBroker,
    VaultDenyReason, VaultError, VaultSecretRef,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

fn backend(name: &str) -> BackendName {
    BackendName::parse(name).unwrap()
}

fn subject() -> Subject {
    Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap()
}

fn secret_ref(kind: ExternalVaultKind, tenant: &str, path: &str) -> VaultSecretRef {
    VaultSecretRef::new(kind, tenant, path).unwrap()
}

fn valid_token(tenant: &str, aud: &str, exp: UnixMillis) -> ReleaseProof {
    ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: "jti_01".to_owned(),
        subject: subject(),
        tenant_id: tenant.to_owned(),
        audience: backend(aud),
        expires_at: exp,
        revoked: false,
        approval_digest: None,
    })
}

fn valid_handle(tenant: &str, aud: &str, exp: UnixMillis) -> ReleaseProof {
    ReleaseProof::CallHandle(CallHandleProof {
        handle_id: "ch_01".to_owned(),
        subject: subject(),
        tenant_id: tenant.to_owned(),
        target_backend: backend(aud),
        expires_at: exp,
        revoked: false,
        already_consumed: false,
        approval_digest: None,
    })
}

#[test]
fn releases_credential_only_for_valid_token_or_call_handle_and_blocks_all_invalid_proofs() {
    let mut vault = InMemoryExternalVault::new();
    let sref = secret_ref(
        ExternalVaultKind::HashiCorpVault,
        "tenant-a",
        "third-party/stripe/access-token",
    );
    let target = backend("stripe-api");
    vault.insert(
        sref.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "vault-canary-1".to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at: T0.plus(Duration::from_secs(120)),
        },
    );

    let mut broker = VaultBroker::default();

    // 1. Valid delegation token succeeds (`ARCH-071`, `ARCH-176`, `RMP-058`).
    let tok = valid_token("tenant-a", "stripe-api", T0.plus(Duration::from_secs(60)));
    match broker.release_for_egress(
        &CredentialReleaseRequest {
            caller_role: CallerRole::EgressGateway,
            route_kind: RouteKind::ToolBackend,
            target_backend: &target,
            requires_brokered_credential: true,
            secret_ref: Some(&sref),
            proof: Some(&tok),
            required_approval_digest: None,
            action_digest: None,
        },
        &mut vault,
        T0,
    ) {
        ReleaseOutcome::Released {
            credential,
            served_from_model_lease,
        } => {
            assert!(!served_from_model_lease);
            assert_eq!(credential.header_name(), "authorization");
            assert_eq!(
                credential.format_egress_header_value(),
                "Bearer vault-canary-1"
            );
        }
        other @ (ReleaseOutcome::NotRequired
        | ReleaseOutcome::Denied { .. }
        | ReleaseOutcome::Outage(_)) => {
            panic!("expected Released for valid token, got {other:?}")
        }
    }

    // 2. Valid call handle succeeds (`ARCH-176`).
    let handle = valid_handle("tenant-a", "stripe-api", T0.plus(Duration::from_secs(60)));
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                proof: Some(&handle),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Released { .. }
    ));

    let fetches_before_refusals = vault.fetch_count;

    // 3. No proof -> 401 MissingProof (`ARCH-176`).
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                proof: None,
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 401,
            detail: VaultDenyReason::MissingProof,
            ..
        }
    ));

    // 4. Expired token -> 401 ExpiredProof (`ARCH-176`).
    let expired_tok = valid_token("tenant-a", "stripe-api", T0);
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                proof: Some(&expired_tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 401,
            detail: VaultDenyReason::ExpiredProof,
            ..
        }
    ));

    // 5. Revoked call handle -> 401 RevokedProof (`ARCH-176`).
    let revoked_handle = ReleaseProof::CallHandle(CallHandleProof {
        handle_id: "ch_rev".to_owned(),
        subject: subject(),
        tenant_id: "tenant-a".to_owned(),
        target_backend: backend("stripe-api"),
        expires_at: T0.plus(Duration::from_secs(60)),
        revoked: true,
        already_consumed: false,
        approval_digest: None,
    });
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                proof: Some(&revoked_handle),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 401,
            reason: Reason::Revoked,
            detail: VaultDenyReason::RevokedProof,
        }
    ));

    // 6. Cross-tenant token (tenant-b asking for tenant-a secret) -> 403 TenantMismatch.
    let cross_tenant = valid_token("tenant-b", "stripe-api", T0.plus(Duration::from_secs(60)));
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                proof: Some(&cross_tenant),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 403,
            detail: VaultDenyReason::TenantMismatch,
            ..
        }
    ));

    // 7. Wrong audience -> 403 AudienceMismatch.
    let wrong_aud = valid_token("tenant-a", "github-api", T0.plus(Duration::from_secs(60)));
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                proof: Some(&wrong_aud),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 403,
            detail: VaultDenyReason::AudienceMismatch,
            ..
        }
    ));

    // 8. Required approval digest H missing -> 403 MissingOrMismatchedApprovalDigest.
    let req_digest = Sha256Digest::from_bytes([0xAB; 32]);
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                proof: Some(&tok),
                required_approval_digest: Some(req_digest),
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 403,
            detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
            ..
        }
    ));

    // None of the refused requests ever touched the external vault!
    assert_eq!(vault.fetch_count, fetches_before_refusals);
}

#[test]
fn agent_never_reads_third_party_credential_and_canary_is_scrubbed() {
    let mut vault = InMemoryExternalVault::new();
    let sref = secret_ref(
        ExternalVaultKind::AwsSecretsManager,
        "tenant-a",
        "prod/crm/oauth-access",
    );
    let target = backend("salesforce-api");
    let canary = "CANARY_THIRD_PARTY_SECRET_847291";
    vault.insert(
        sref.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: canary.to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at: T0.plus(Duration::from_secs(180)),
        },
    );

    let mut broker = VaultBroker::default();
    let tok = valid_token(
        "tenant-a",
        "salesforce-api",
        T0.plus(Duration::from_secs(60)),
    );

    // Direct request by an agent workload is REFUSED with zero vault fetches (`PRIN-133`, `ARCH-072`).
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::AgentWorkload,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                proof: Some(&tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: VaultDenyReason::DirectAgentReadForbidden,
        }
    ));
    assert_eq!(vault.fetch_count, 0);

    // Egress gateway obtains the canary for the upstream call, but neither Debug output nor
    // scrubbed agent-visible response ever contains the canary (`PRIN-133`, `ARCH-072`).
    let ReleaseOutcome::Released { credential, .. } = broker.release_for_egress(
        &CredentialReleaseRequest {
            caller_role: CallerRole::EgressGateway,
            route_kind: RouteKind::ToolBackend,
            target_backend: &target,
            requires_brokered_credential: true,
            secret_ref: Some(&sref),
            proof: Some(&tok),
            required_approval_digest: None,
            action_digest: None,
        },
        &mut vault,
        T0,
    ) else {
        panic!("expected Released for EgressGateway");
    };
    assert!(!format!("{credential:?}").contains(canary));
    let upstream_echo = format!("error: rejected token {canary} on endpoint /v2/accounts");
    let agent_visible = credential.scrub_agent_visible_text(&upstream_echo);
    assert!(!agent_visible.contains(canary));
    assert!(agent_visible.contains("[REDACTED_BROKERED_CREDENTIAL]"));
}

#[test]
fn enforces_short_lived_credentials_and_rejects_refresh_tokens_and_path_traversal() {
    // Path traversal attempts rejected before vault access.
    assert!(
        VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "t1", "../other/secret").is_err()
    );
    assert!(
        VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "t1", "/leading/slash").is_err()
    );
    assert!(VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "t1", "a//b").is_err());
    assert!(VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "../evil", "a/b").is_err());

    let mut vault = InMemoryExternalVault::new();
    let sref_refresh = secret_ref(
        ExternalVaultKind::GcpSecretManager,
        "tenant-a",
        "oauth/refresh",
    );
    let sref_long = secret_ref(
        ExternalVaultKind::GcpSecretManager,
        "tenant-a",
        "oauth/long",
    );
    let target = backend("gdrive-api");

    vault.insert(
        sref_refresh.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "refresh_tok_123".to_owned(),
            kind: CredentialKind::RefreshToken,
            expires_at: T0.plus(Duration::from_secs(60)),
        },
    );
    vault.insert(
        sref_long.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "static_30d_secret".to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at: T0.plus(Duration::from_secs(30 * 86_400)),
        },
    );

    let mut broker = VaultBroker::default();
    let tok = valid_token("tenant-a", "gdrive-api", T0.plus(Duration::from_secs(60)));

    // Refresh token refused (`ARCH-177`).
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref_refresh),
                proof: Some(&tok),
                required_approval_digest: None,
            action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Outage(ref o)
            if o.http_status == 503
                && matches!(
                    o.detail,
                    VaultError::NonCompliantCredential(CredentialError::ForbiddenCredentialKind)
                )
    ));

    // Over-long lifetime refused (`ARCH-177`).
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref_long),
                proof: Some(&tok),
                required_approval_digest: None,
            action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Outage(ref o)
            if o.http_status == 503
                && matches!(
                    o.detail,
                    VaultError::NonCompliantCredential(CredentialError::LifetimeTooLong { .. })
                )
    ));
}

#[test]
fn enforces_250ms_deadline_503_for_tools_and_single_60s_lease_for_model_routes() {
    let mut vault = InMemoryExternalVault::new();
    let tool_ref = secret_ref(ExternalVaultKind::HashiCorpVault, "tenant-a", "tools/jira");
    let model_ref = secret_ref(
        ExternalVaultKind::HashiCorpVault,
        "tenant-a",
        "models/openai",
    );
    let tool_backend = backend("jira-api");
    let model_backend = backend("openai-api");

    vault.insert(
        tool_ref.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "jira_ephemeral_tok".to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at: T0.plus(Duration::from_secs(300)),
        },
    );
    vault.insert(
        model_ref.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "llm_provider_lease_key".to_owned(),
            kind: CredentialKind::ShortLivedApiKey,
            expires_at: T0.plus(Duration::from_secs(300)),
        },
    );

    let mut broker = VaultBroker::default();
    let tool_tok = valid_token("tenant-a", "jira-api", T0.plus(Duration::from_secs(600)));
    let model_tok = valid_token("tenant-a", "openai-api", T0.plus(Duration::from_secs(600)));

    // 1. Uncredentialed route makes ZERO vault calls (`ARCH-179`).
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &tool_backend,
                requires_brokered_credential: false,
                secret_ref: None,
                proof: Some(&tool_tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::NotRequired
    ));
    assert_eq!(vault.fetch_count, 0);

    // 2. 240 ms latency succeeds (`DEP-120`) for both tool and model routes (model acquires 60s lease).
    vault.simulated_latency = Duration::from_millis(240);
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &tool_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&tool_ref),
                proof: Some(&tool_tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Released {
            served_from_model_lease: false,
            ..
        }
    ));
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ModelProvider,
                target_backend: &model_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&model_ref),
                proof: Some(&model_tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Released {
            served_from_model_lease: false,
            ..
        }
    ));

    // 3. 260 ms exceeds 250 ms deadline -> tool route gets 503 Timeout (`DEP-120`, `DEP-121`).
    vault.simulated_latency = Duration::from_millis(260);
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &tool_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&tool_ref),
                proof: Some(&tool_tok),
                required_approval_digest: None,
            action_digest: None,
            },
            &mut vault,
            T0.plus(Duration::from_secs(1)),
        ),
        ReleaseOutcome::Outage(ref o)
            if o.http_status == 503 && o.retry_after_secs >= 1 && o.detail == VaultError::Timeout
    ));

    // 4. Stop vault completely (`Unavailable`).
    vault.forced_error = Some(VaultError::Unavailable);

    // Tool route gets 503 IMMEDIATELY (`DEP-121`).
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &tool_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&tool_ref),
                proof: Some(&tool_tok),
                required_approval_digest: None,
            action_digest: None,
            },
            &mut vault,
            T0.plus(Duration::from_secs(2)),
        ),
        ReleaseOutcome::Outage(ref o)
            if o.http_status == 503
                && o.retry_after_secs >= 1
                && o.reason == Reason::DependencyUnavailable
    ));

    // Model route continues on its existing 60-second lease at T0 + 60s (`DEP-122`).
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ModelProvider,
                target_backend: &model_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&model_ref),
                proof: Some(&model_tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0.plus(MODEL_ROUTE_OUTAGE_LEASE),
        ),
        ReleaseOutcome::Released {
            served_from_model_lease: true,
            ..
        }
    ));

    // Model route at T0 + 60,001 ms (1 ms past 60s lease) gets 503 (`DEP-122`).
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ModelProvider,
                target_backend: &model_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&model_ref),
                proof: Some(&model_tok),
                required_approval_digest: None,
            action_digest: None,
            },
            &mut vault,
            T0.plus(Duration::from_millis(60_001)),
        ),
        ReleaseOutcome::Outage(ref o) if o.http_status == 503 && o.retry_after_secs >= 1
    ));
}

#[test]
fn secret_references_validate_each_input_and_preserve_the_wire_format() {
    let reference = secret_ref(
        ExternalVaultKind::CustomExternal,
        "test.tenant",
        "service/key",
    );
    let encoded = serde_json::to_value(&reference).unwrap();
    let decoded: VaultSecretRef = serde_json::from_value(encoded.clone()).unwrap();
    assert_eq!(decoded.vault_kind(), ExternalVaultKind::CustomExternal);
    assert_eq!(decoded.tenant_id(), "test.tenant");
    assert_eq!(decoded.secret_path(), "service/key");
    assert_eq!(decoded, reference);

    for tenant in [".", "..", "a..b"] {
        assert!(
            VaultSecretRef::new(reference.vault_kind(), tenant, reference.secret_path()).is_err()
        );
        let mut bad = encoded.clone();
        bad["tenant_id"] = tenant.into();
        assert!(serde_json::from_value::<VaultSecretRef>(bad).is_err());
    }
    let mut bad_path = encoded.clone();
    bad_path["secret_path"] = "a/./b".into();
    assert!(serde_json::from_value::<VaultSecretRef>(bad_path).is_err());
    let mut extra_field = encoded;
    extra_field["unrecognized"] = true.into();
    assert!(serde_json::from_value::<VaultSecretRef>(extra_field).is_err());
}

#[test]
fn headers_require_an_ascii_field_name_and_visible_prefix_and_value() {
    use tatarus_vault::{DEFAULT_MAX_CREDENTIAL_TTL, EgressCredential};
    for (name, prefix, value, expected) in [
        ("x-ü", "", "valid", CredentialError::InvalidHeaderName),
        ("x(y)", "", "valid", CredentialError::InvalidHeaderName),
        (" x-key", "", "valid", CredentialError::InvalidHeaderName),
        (
            "x-key",
            "préfix",
            "valid",
            CredentialError::InvalidHeaderName,
        ),
        (
            "x-key",
            "two words",
            "valid",
            CredentialError::InvalidHeaderName,
        ),
        ("x-key", "", "välue", CredentialError::InvalidSecretValue),
    ] {
        let result = EgressCredential::new(
            name,
            prefix,
            value.to_owned(),
            CredentialKind::ShortLivedApiKey,
            T0.plus(Duration::from_secs(10)),
            T0,
            DEFAULT_MAX_CREDENTIAL_TTL,
        );
        assert_eq!(result.unwrap_err(), expected);
    }
}

#[test]
fn invalidated_or_expired_model_lease_is_never_used_in_a_later_outage() {
    let sref = secret_ref(
        ExternalVaultKind::CustomExternal,
        "tenant-a",
        "provider/key",
    );
    let target = backend("provider-api");
    let proof = valid_token(
        "tenant-a",
        "provider-api",
        T0.plus(Duration::from_secs(120)),
    );
    let request = CredentialReleaseRequest {
        caller_role: CallerRole::EgressGateway,
        route_kind: RouteKind::ModelProvider,
        target_backend: &target,
        requires_brokered_credential: true,
        secret_ref: Some(&sref),
        proof: Some(&proof),
        required_approval_digest: None,
        action_digest: None,
    };
    let expires_at = T0.plus(Duration::from_secs(10));
    let mut vault = InMemoryExternalVault::new();
    vault.insert(
        sref.clone(),
        StoredVaultSecret {
            header_name: "x-key".to_owned(),
            header_prefix: String::new(),
            secret: "test-value".to_owned(),
            kind: CredentialKind::ShortLivedApiKey,
            expires_at,
        },
    );
    for (error, now) in [
        (VaultError::Unavailable, UnixMillis(T0.0 - 1)),
        (VaultError::Unavailable, expires_at),
        (VaultError::SecretNotFound, T0),
        (
            VaultError::NonCompliantCredential(CredentialError::InvalidHeaderName),
            T0,
        ),
    ] {
        let mut broker = VaultBroker::default();
        vault.forced_error = None;
        assert!(matches!(
            broker.release_for_egress(&request, &mut vault, T0),
            ReleaseOutcome::Released {
                served_from_model_lease: false,
                ..
            }
        ));
        vault.forced_error = Some(error);
        assert!(matches!(
            broker.release_for_egress(&request, &mut vault, now),
            ReleaseOutcome::Outage(_)
        ));
        vault.forced_error = Some(VaultError::Unavailable);
        assert!(matches!(
            broker.release_for_egress(&request, &mut vault, T0),
            ReleaseOutcome::Outage(_)
        ));
    }
}

#[test]
fn raw_vault_reply_and_stored_secret_redact_debug_and_zeroize_headers() {
    let secret_value = "super-secret-value-123";
    let stored = StoredVaultSecret {
        header_name: "authorization".to_owned(),
        header_prefix: "Bearer".to_owned(),
        secret: secret_value.to_owned(),
        kind: CredentialKind::ShortLivedAccessToken,
        expires_at: T0.plus(Duration::from_secs(60)),
    };
    let stored_dbg = format!("{stored:?}");
    assert!(stored_dbg.contains("<redacted>"));
    assert!(!stored_dbg.contains(secret_value));

    let raw = RawVaultReply {
        header_name: "authorization".to_owned(),
        header_prefix: "Bearer".to_owned(),
        secret: secret_value.to_owned(),
        kind: CredentialKind::ShortLivedAccessToken,
        expires_at: T0.plus(Duration::from_secs(60)),
        elapsed: Duration::from_millis(5),
    };
    let raw_dbg = format!("{raw:?}");
    assert!(raw_dbg.contains("<redacted>"));
    assert!(!raw_dbg.contains(secret_value));
    drop(raw);

    let sref = secret_ref(ExternalVaultKind::HashiCorpVault, "tenant-a", "stripe/key");
    let target = backend("stripe-api");
    let mut vault = InMemoryExternalVault::new();
    vault.insert(sref.clone(), stored);

    let mut broker = VaultBroker::default();
    let tok = valid_token("tenant-a", "stripe-api", T0.plus(Duration::from_secs(60)));
    match broker.release_for_egress(
        &CredentialReleaseRequest {
            caller_role: CallerRole::EgressGateway,
            route_kind: RouteKind::ToolBackend,
            target_backend: &target,
            requires_brokered_credential: true,
            secret_ref: Some(&sref),
            proof: Some(&tok),
            required_approval_digest: None,
            action_digest: None,
        },
        &mut vault,
        T0,
    ) {
        ReleaseOutcome::Released { credential, .. } => {
            let header = credential.format_zeroizing_header_value();
            assert_eq!(header.as_str(), "Bearer super-secret-value-123");
        }
        other @ (ReleaseOutcome::NotRequired
        | ReleaseOutcome::Denied { .. }
        | ReleaseOutcome::Outage(_)) => {
            panic!("expected Released outcome, got {other:?}")
        }
    }
}

#[test]
fn enforces_secret_backend_binding_server_side_approval_call_handle_replay_clamping_and_header_denylist()
 {
    use tatarus_vault::{
        DEFAULT_MAX_CREDENTIAL_TTL, EgressCredential, ExternalVaultPort, VAULT_DEADLINE,
        compute_call_approval_digest,
    };

    // 1. `TG-AUD-091`: Reserved, framing, and internal headers are rejected by `EgressCredential::new`.
    for bad_header in [
        "Host",
        "Transfer-Encoding",
        "Content-Length",
        "Connection",
        "Signature",
        "Signature-Input",
        "Content-Digest",
        "Baggage",
        "Forwarded",
        "X-Tatarus-Actor",
        "X_Tatarus_Spiffe_Id",
        "X-Forwarded-For",
        "X-Envoy-Original-Path",
        "Mcp-Param-Tenant",
    ] {
        assert_eq!(
            EgressCredential::new(
                bad_header,
                "Bearer",
                "tok".to_owned(),
                CredentialKind::ShortLivedAccessToken,
                T0.plus(Duration::from_secs(30)),
                T0,
                DEFAULT_MAX_CREDENTIAL_TTL,
            )
            .unwrap_err(),
            CredentialError::InvalidHeaderName,
            "reserved header {bad_header} must be rejected"
        );
    }

    // 2. `TG-AUD-017`: A low-value backend proof (`weather-api`) cannot release `stripe-api`'s secret.
    let stripe_ref = secret_ref(
        ExternalVaultKind::HashiCorpVault,
        "tenant-a",
        "prod/stripe/api-key",
    );
    let unbound_ref = secret_ref(
        ExternalVaultKind::HashiCorpVault,
        "tenant-a",
        "prod/unmapped/key",
    );
    let stripe_backend = backend("stripe-api");
    let weather_backend = backend("weather-api");

    let mut vault = InMemoryExternalVault::new();
    vault.insert(
        stripe_ref.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "stripe_ephemeral_secret".to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at: T0.plus(Duration::from_secs(300)),
        },
    );

    let mut broker = VaultBroker::default().with_strict_backend_binding(true);
    broker.bind_secret_to_backend(&stripe_ref, stripe_backend.clone());

    let weather_tok = valid_token("tenant-a", "weather-api", T0.plus(Duration::from_secs(60)));
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &weather_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&weather_tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 403,
            detail: VaultDenyReason::SecretBackendMismatch,
            ..
        }
    ));
    // Unmapped secret under `strict_backend_binding` also fails closed.
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &weather_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&unbound_ref),
                proof: Some(&weather_tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 403,
            detail: VaultDenyReason::SecretBackendMismatch,
            ..
        }
    ));
    assert_eq!(vault.fetch_count, 0);

    // 3. `NTG-SWARM-002` + `TG-AUD-057`: Server-side approval digest `H` derivation, `CallHandle`
    //    approval parity, stateful single-use `CallHandle` replay tracking, and clamping tool
    //    credential `expires_at` to `proof.expires_at()`.
    let action_digest = Sha256Digest::from_bytes([0x5A; 32]);
    let deterministic_digest_fn = |transcript: &[u8]| -> Sha256Digest {
        // Test-only transcript commitment (distinct inputs map to distinct 32-byte digests).
        let mut acc = [0_u8; 32];
        for (i, &b) in transcript.iter().enumerate() {
            acc[i % 32] = acc[i % 32].wrapping_mul(31).wrapping_add(b);
        }
        Sha256Digest::from_bytes(acc)
    };
    let expected_h = broker.bind_route_approval_action_with(
        stripe_backend.clone(),
        &stripe_ref,
        &action_digest,
        deterministic_digest_fn,
    );
    assert_eq!(
        expected_h,
        compute_call_approval_digest(
            "tenant-a",
            &stripe_backend,
            &stripe_ref,
            &action_digest,
            deterministic_digest_fn,
        )
    );
    // Changing backend or secret_path changes the domain-separated approval transcript!
    assert_ne!(
        expected_h,
        compute_call_approval_digest(
            "tenant-a",
            &weather_backend,
            &stripe_ref,
            &action_digest,
            deterministic_digest_fn,
        )
    );

    // Caller omitting `required_approval_digest: None` cannot bypass server-side approval policy!
    let unapproved_tok = valid_token("tenant-a", "stripe-api", T0.plus(Duration::from_secs(30)));
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &stripe_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&unapproved_tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 403,
            detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
            ..
        }
    ));

    // Approved `CallHandle` with matching `expected_h` succeeds ONCE, clamps `expires_at` from
    // `T0 + 300s` down to `proof.expires_at()` (`T0 + 25s`), and refuses replay even when
    // re-presented with `already_consumed: false`!
    let approved_handle = ReleaseProof::CallHandle(CallHandleProof {
        handle_id: "ch_approved_single_use".to_owned(),
        subject: subject(),
        tenant_id: "tenant-a".to_owned(),
        target_backend: stripe_backend.clone(),
        expires_at: T0.plus(Duration::from_secs(25)),
        revoked: false,
        already_consumed: false,
        approval_digest: Some(expected_h),
    });
    let ReleaseOutcome::Released { credential, .. } = broker.release_for_egress(
        &CredentialReleaseRequest {
            caller_role: CallerRole::EgressGateway,
            route_kind: RouteKind::ToolBackend,
            target_backend: &stripe_backend,
            requires_brokered_credential: true,
            secret_ref: Some(&stripe_ref),
            proof: Some(&approved_handle),
            required_approval_digest: None,
            action_digest: None,
        },
        &mut vault,
        T0,
    ) else {
        panic!("expected approved CallHandle to release credential");
    };
    assert_eq!(credential.expires_at(), T0.plus(Duration::from_secs(25)));

    // Second attempt with the exact same `CallHandleProof` (`already_consumed: false`) is blocked
    // with ZERO additional vault calls (`NTG-SWARM-047`)!
    let calls_before_replay = vault.fetch_count;
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &stripe_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&approved_handle),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0.plus(Duration::from_secs(1)),
        ),
        ReleaseOutcome::Denied {
            http_status: 401,
            detail: VaultDenyReason::ConsumedCallHandle,
            ..
        }
    ));
    assert_eq!(
        vault.fetch_count, calls_before_replay,
        "replayed CallHandle must trigger zero external vault calls"
    );

    // 3b. Pre-marked `already_consumed: true` CallHandle is ALSO refused with zero vault calls (`NTG-SWARM-047`).
    let pre_consumed_handle = ReleaseProof::CallHandle(CallHandleProof {
        handle_id: "ch_pre_consumed".to_owned(),
        subject: subject(),
        tenant_id: "tenant-a".to_owned(),
        target_backend: stripe_backend.clone(),
        expires_at: T0.plus(Duration::from_secs(25)),
        revoked: false,
        already_consumed: true,
        approval_digest: Some(expected_h),
    });
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &stripe_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&pre_consumed_handle),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 401,
            detail: VaultDenyReason::ConsumedCallHandle,
            ..
        }
    ));
    assert_eq!(vault.fetch_count, calls_before_replay);

    // 4. `TG-AUD-057`: Monotonic `Instant` catches a slow adapter even if `raw.elapsed` lies!
    struct LyingSlowVault;
    impl ExternalVaultPort for LyingSlowVault {
        fn fetch_short_lived_credential(
            &mut self,
            _secret_ref: &VaultSecretRef,
            _deadline: Duration,
        ) -> Result<RawVaultReply, VaultError> {
            std::thread::sleep(VAULT_DEADLINE + Duration::from_millis(20));
            Ok(RawVaultReply {
                header_name: "authorization".to_owned(),
                header_prefix: "Bearer".to_owned(),
                secret: "late-secret".to_owned(),
                kind: CredentialKind::ShortLivedAccessToken,
                expires_at: T0.plus(Duration::from_secs(60)),
                elapsed: Duration::from_millis(1),
            })
        }
    }

    let mut plain_broker = VaultBroker::default();
    let mut slow_vault = LyingSlowVault;
    let tok = valid_token("tenant-a", "stripe-api", T0.plus(Duration::from_secs(60)));
    assert!(matches!(
        plain_broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &stripe_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&tok),
                required_approval_digest: None,
            action_digest: None,
            },
            &mut slow_vault,
            T0,
        ),
        ReleaseOutcome::Outage(ref o) if o.detail == VaultError::Timeout
    ));
}

#[test]
fn sealed_verified_release_proof_min_secret_len_and_encoded_echo_scrubbing_hold() {
    use tatarus_vault::{
        DEFAULT_MAX_CREDENTIAL_TTL, EgressCredential, ReleaseProofVerifier,
        VerifiedCredentialReleaseRequest, VerifiedReleaseProof,
    };

    // 1. Short (< 8 char) secrets are refused (`MIN_SECRET_LEN`).
    for short in ["a", "1234567"] {
        assert!(matches!(
            EgressCredential::new(
                "authorization",
                "Bearer",
                short.to_owned(),
                CredentialKind::ShortLivedAccessToken,
                T0.plus(Duration::from_secs(60)),
                T0,
                DEFAULT_MAX_CREDENTIAL_TTL,
            ),
            Err(CredentialError::InvalidSecretValue)
        ));
    }

    // 2. Multi-encoding echo scrubbing catches verbatim, JSON-escaped, URL-encoded,
    //    HTML-escaped, Base64, and partial `\u00XX` echoes.
    let secret = r#"sk/live&99"a"#;
    let cred = EgressCredential::new(
        "authorization",
        "Bearer",
        secret.to_owned(),
        CredentialKind::ShortLivedAccessToken,
        T0.plus(Duration::from_secs(60)),
        T0,
        DEFAULT_MAX_CREDENTIAL_TTL,
    )
    .unwrap();
    let encoded_samples = [
        format!("verbatim: {secret}"),
        r#"json: sk\/live&99\"a"#.to_owned(),
        "url-upper: sk%2Flive%2699%22a".to_owned(),
        "url-lower: sk%2flive%2699%22a".to_owned(),
        "html: sk/live&amp;99&quot;a".to_owned(),
        "b64: c2svbGl2ZSY5OSJh".to_owned(),
        r#"partial-unicode: \u0073k/live&99"a"#.to_owned(),
    ];
    for sample in &encoded_samples {
        let scrubbed = cred.scrub_agent_visible_text(sample);
        assert!(
            scrubbed.contains("[REDACTED_BROKERED_CREDENTIAL]"),
            "failed to scrub encoded echo: {sample} -> {scrubbed}"
        );
        assert!(!scrubbed.contains(secret));
    }

    // 3. `VerifiedReleaseProof` + `release_for_egress_verified` (`F101-3`).
    struct StaticVerifier {
        expected_raw: &'static str,
        proof: ReleaseProof,
    }
    impl ReleaseProofVerifier for StaticVerifier {
        fn verify_proof(&self, raw_proof: &str, _now: UnixMillis) -> Option<ReleaseProof> {
            (raw_proof == self.expected_raw).then(|| self.proof.clone())
        }
    }

    let backend = backend("billing");
    let secret_ref =
        VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, "tenant-a", "billing/tok").unwrap();
    let verifier = StaticVerifier {
        expected_raw: "signed-jws-token",
        proof: valid_token("tenant-a", "billing", T0.plus(Duration::from_secs(60))),
    };
    assert!(VerifiedReleaseProof::verify(&verifier, "forged-token", T0).is_none());
    let verified = VerifiedReleaseProof::verify(&verifier, "signed-jws-token", T0).unwrap();

    let mut vault = InMemoryExternalVault::default();
    vault.insert(
        secret_ref.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "billing_ephemeral_token_01".to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at: T0.plus(Duration::from_secs(60)),
        },
    );
    let mut broker = VaultBroker::default();
    let out = broker.release_for_egress_verified(
        &VerifiedCredentialReleaseRequest {
            caller_role: CallerRole::EgressGateway,
            route_kind: RouteKind::ToolBackend,
            target_backend: &backend,
            requires_brokered_credential: true,
            secret_ref: Some(&secret_ref),
            proof: Some(&verified),
            required_approval_digest: None,
            action_digest: None,
        },
        &mut vault,
        T0,
    );
    assert!(matches!(out, ReleaseOutcome::Released { .. }));
}

#[test]
fn enforces_per_call_approval_digest_require_only_fail_closed_single_use_tokens_and_replay_capacity()
 {
    use std::cell::RefCell;
    use std::rc::Rc;
    use tatarus_vault::{
        InMemoryProofReplayStore, MAX_REF_LEN, ProofReplayKind, ProofReplayStore, ReplayCheck,
        compute_call_approval_digest,
    };

    fn test_hash(transcript: &[u8]) -> Sha256Digest {
        let mut acc = [0xA5_u8; 32];
        for (i, &b) in transcript.iter().enumerate() {
            acc[i % 32] = acc[i % 32].wrapping_mul(33).wrapping_add(b);
        }
        Sha256Digest::from_bytes(acc)
    }

    let stripe_ref = secret_ref(
        ExternalVaultKind::HashiCorpVault,
        "tenant-a",
        "prod/stripe/payout",
    );
    let stripe_backend = backend("stripe-api");
    let mut vault = InMemoryExternalVault::new();
    vault.insert(
        stripe_ref.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "stripe_ephemeral_token_01".to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at: T0.plus(Duration::from_secs(300)),
        },
    );

    // 1. CCA-005: Require-only mode without a pinned digest or broker-side
    //    `approval_hasher` MUST fail closed and never echo caller-supplied
    //    `required_approval_digest`.
    let mut require_only_broker = VaultBroker::default();
    require_only_broker.require_approval_for_route(stripe_backend.clone(), &stripe_ref);
    let caller_echo_digest = Sha256Digest::from_bytes([0xCC; 32]);
    let echoed_tok = ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: "jti_echo_01".to_owned(),
        subject: subject(),
        tenant_id: "tenant-a".to_owned(),
        audience: stripe_backend.clone(),
        expires_at: T0.plus(Duration::from_secs(60)),
        revoked: false,
        approval_digest: Some(caller_echo_digest),
    });
    assert!(matches!(
        require_only_broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &stripe_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&echoed_tok),
                required_approval_digest: Some(caller_echo_digest),
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 403,
            detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
            ..
        }
    ));
    assert_eq!(vault.fetch_count, 0);

    // 2. CCA-005: Per-call recomputation of `H` over `action_digest`.
    //    Pin/approve action A; a proof for action A MUST NOT release for a
    //    request describing action B, and a second release with the same
    //    approved DelegationToken MUST be denied (`ConsumedDelegationToken`).
    let action_a = Sha256Digest::from_bytes([0x11; 32]);
    let action_b = Sha256Digest::from_bytes([0x22; 32]);
    let digest_a = compute_call_approval_digest(
        "tenant-a",
        &stripe_backend,
        &stripe_ref,
        &action_a,
        test_hash,
    );
    let mut broker = VaultBroker::default().with_approval_hasher(test_hash);
    broker.require_approval_for_route(stripe_backend.clone(), &stripe_ref);

    let approved_tok_a = ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: "jti_approved_a".to_owned(),
        subject: subject(),
        tenant_id: "tenant-a".to_owned(),
        audience: stripe_backend.clone(),
        expires_at: T0.plus(Duration::from_secs(60)),
        revoked: false,
        approval_digest: Some(digest_a),
    });

    // Presenting proof for action A with action B fails closed!
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &stripe_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&approved_tok_a),
                required_approval_digest: None,
                action_digest: Some(action_b),
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Denied {
            http_status: 403,
            detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
            ..
        }
    ));
    assert_eq!(vault.fetch_count, 0);

    // Presenting proof for action A with action A succeeds ONCE...
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &stripe_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&approved_tok_a),
                required_approval_digest: None,
                action_digest: Some(action_a),
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Released { .. }
    ));
    let fetches_after_first = vault.fetch_count;

    // ...and replaying the same approved DelegationToken is refused with ZERO vault calls!
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &stripe_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&approved_tok_a),
                required_approval_digest: None,
                action_digest: Some(action_a),
            },
            &mut vault,
            T0.plus(Duration::from_secs(1)),
        ),
        ReleaseOutcome::Denied {
            http_status: 401,
            detail: VaultDenyReason::ConsumedDelegationToken,
            ..
        }
    ));
    assert_eq!(vault.fetch_count, fetches_after_first);

    // 3. CCA-015: Oversize / empty / control-char proof IDs are refused before replay store.
    let bad_ids = [
        String::new(),
        "a".repeat(MAX_REF_LEN + 1),
        "bad id with space".to_owned(),
        "bad\nid".to_owned(),
    ];
    for bad_id in bad_ids {
        let bad_handle = ReleaseProof::CallHandle(CallHandleProof {
            handle_id: bad_id,
            subject: subject(),
            tenant_id: "tenant-a".to_owned(),
            target_backend: stripe_backend.clone(),
            expires_at: T0.plus(Duration::from_secs(60)),
            revoked: false,
            already_consumed: false,
            approval_digest: None,
        });
        assert!(matches!(
            broker.release_for_egress(
                &CredentialReleaseRequest {
                    caller_role: CallerRole::EgressGateway,
                    route_kind: RouteKind::ToolBackend,
                    target_backend: &stripe_backend,
                    requires_brokered_credential: true,
                    secret_ref: Some(&stripe_ref),
                    proof: Some(&bad_handle),
                    required_approval_digest: None,
                    action_digest: None,
                },
                &mut vault,
                T0,
            ),
            ReleaseOutcome::Denied {
                http_status: 401,
                detail: VaultDenyReason::InvalidProofId,
                ..
            }
        ));
    }

    // 4. CCA-015: Replay store NEVER evicts unexpired entries at capacity, and
    //    a shared ProofReplayStore blocks cross-replica replay!
    struct SharedReplayStore(Rc<RefCell<InMemoryProofReplayStore>>);
    impl ProofReplayStore for SharedReplayStore {
        fn check_fresh(
            &mut self,
            kind: ProofReplayKind,
            tenant_id: &str,
            proof_id: &str,
            now: UnixMillis,
        ) -> ReplayCheck {
            self.0
                .borrow_mut()
                .check_fresh(kind, tenant_id, proof_id, now)
        }

        fn record_consumed(
            &mut self,
            kind: ProofReplayKind,
            tenant_id: &str,
            proof_id: &str,
            expires_at: UnixMillis,
            now: UnixMillis,
        ) -> Result<(), VaultError> {
            self.0
                .borrow_mut()
                .record_consumed(kind, tenant_id, proof_id, expires_at, now)
        }
    }

    let shared = Rc::new(RefCell::new(InMemoryProofReplayStore::new(3)));
    let mut replica_a =
        VaultBroker::default().with_replay_store(Box::new(SharedReplayStore(Rc::clone(&shared))));
    let mut replica_b =
        VaultBroker::default().with_replay_store(Box::new(SharedReplayStore(Rc::clone(&shared))));

    let mk_handle = |id: &str| {
        ReleaseProof::CallHandle(CallHandleProof {
            handle_id: id.to_owned(),
            subject: subject(),
            tenant_id: "tenant-a".to_owned(),
            target_backend: stripe_backend.clone(),
            expires_at: T0.plus(Duration::from_secs(60)),
            revoked: false,
            already_consumed: false,
            approval_digest: None,
        })
    };

    let h1 = mk_handle("ch_cap_1");
    let h2 = mk_handle("ch_cap_2");
    let h3 = mk_handle("ch_cap_3");
    let h4 = mk_handle("ch_cap_4");

    for h in [&h1, &h2, &h3] {
        assert!(matches!(
            replica_a.release_for_egress(
                &CredentialReleaseRequest {
                    caller_role: CallerRole::EgressGateway,
                    route_kind: RouteKind::ToolBackend,
                    target_backend: &stripe_backend,
                    requires_brokered_credential: true,
                    secret_ref: Some(&stripe_ref),
                    proof: Some(h),
                    required_approval_digest: None,
                    action_digest: None,
                },
                &mut vault,
                T0,
            ),
            ReleaseOutcome::Released { .. }
        ));
    }

    // Store is now full with 3 unexpired entries: a 4th handle fails closed 503
    // instead of evicting h1...
    assert!(matches!(
        replica_a.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &stripe_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&h4),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0.plus(Duration::from_secs(1)),
        ),
        ReleaseOutcome::Outage(ref o) if o.http_status == 503 && o.detail == VaultError::ReplayCacheFull
    ));

    // ...and re-presenting h1 on replica B is STILL refused as ConsumedCallHandle!
    assert!(matches!(
        replica_b.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &stripe_backend,
                requires_brokered_credential: true,
                secret_ref: Some(&stripe_ref),
                proof: Some(&h1),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0.plus(Duration::from_secs(2)),
        ),
        ReleaseOutcome::Denied {
            http_status: 401,
            detail: VaultDenyReason::ConsumedCallHandle,
            ..
        }
    ));
}

#[test]
fn degenerate_short_secrets_fail_and_encoded_echoes_are_scrubbed() {
    use tatarus_vault::{DEFAULT_MAX_CREDENTIAL_TTL, EgressCredential};
    let sref = secret_ref(
        ExternalVaultKind::HashiCorpVault,
        "tenant-a",
        "stripe/short",
    );
    let target = backend("stripe-api");
    let mut vault = InMemoryExternalVault::new();
    vault.insert(
        sref.clone(),
        StoredVaultSecret {
            header_name: "authorization".to_owned(),
            header_prefix: "Bearer".to_owned(),
            secret: "tiny!".to_owned(),
            kind: CredentialKind::ShortLivedAccessToken,
            expires_at: T0.plus(Duration::from_secs(60)),
        },
    );

    let mut broker = VaultBroker::default();
    broker.bind_secret_to_backend(&sref, target.clone());
    let tok = valid_token("tenant-a", "stripe-api", T0.plus(Duration::from_secs(60)));
    assert!(matches!(
        broker.release_for_egress(
            &CredentialReleaseRequest {
                caller_role: CallerRole::EgressGateway,
                route_kind: RouteKind::ToolBackend,
                target_backend: &target,
                requires_brokered_credential: true,
                secret_ref: Some(&sref),
                proof: Some(&tok),
                required_approval_digest: None,
                action_digest: None,
            },
            &mut vault,
            T0,
        ),
        ReleaseOutcome::Outage(ref o)
            if o.detail == VaultError::NonCompliantCredential(CredentialError::InvalidSecretValue)
    ));

    let cred = EgressCredential::new(
        "authorization",
        "Bearer",
        "canary/tok=42&x".to_owned(),
        CredentialKind::ShortLivedAccessToken,
        T0.plus(Duration::from_secs(60)),
        T0,
        DEFAULT_MAX_CREDENTIAL_TTL,
    )
    .unwrap();
    let echoed =
        r#"{"err":"header Bearer canary%2Ftok%3D42%26x and json \"canary\/tok=42\u0026x\" ok"}"#;
    let scrubbed = cred.scrub_agent_visible_text(echoed);
    assert!(!scrubbed.contains("canary"));
    assert_eq!(
        scrubbed.matches("[REDACTED_BROKERED_CREDENTIAL]").count(),
        2
    );
}
